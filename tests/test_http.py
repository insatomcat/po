# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The HTTP layer the services share, and the unified service from its command line."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest
from conftest import ROOT

import http_json

Answer = tuple[int, dict[str, str], bytes]


def _request(port: int, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> Answer:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def _error(answer: Answer) -> str:
    return json.loads(answer[2])["error"]


@pytest.fixture
def server() -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            http_json.serve(self, self._route)

        do_GET = do_POST = do_DELETE = _handle

        def _route(self, body: bytes | None) -> tuple:
            if self.path == "/fails":
                raise RuntimeError("boom")
            if self.path == "/moved":
                return 303, "", "text/plain", {"Location": "/"}
            if self.command == "DELETE":
                return 204, None
            return 200, {"body": None if body is None else body.decode()}

        def log_message(self, format: str, *args: object) -> None:
            pass

    httpd = http_json.Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def test_answers(server: int) -> None:
    assert json.loads(_request(server, "POST", "/", b"x")[2]) == {"body": "x"}
    assert json.loads(_request(server, "GET", "/")[2]) == {"body": None}
    status, headers, body = _request(server, "DELETE", "/")
    assert (status, body) == (204, b"") and "Content-Type" not in headers
    assert _request(server, "GET", "/moved")[1]["Location"] == "/"


def test_a_failure_is_answered_and_logged(server: int, caplog: pytest.LogCaptureFixture) -> None:
    answer = _request(server, "GET", "/fails")
    assert answer[0] == 500 and "boom" in _error(answer)
    assert any(record.exc_info for record in caplog.records)


@pytest.mark.parametrize(("length", "status"), [("x", 400), ("-1", 400), (str(http_json.MAX_BODY_BYTES + 1), 413)])
def test_a_length_that_is_not_one(server: int, length: str, status: int) -> None:
    answer = _request(server, "POST", "/", headers={"Content-Length": length})
    assert answer[0] == status and _error(answer)


@pytest.mark.parametrize(
    ("headers", "accepted"),
    [
        ({}, True),  # curl, the command lines
        ({"Origin": "http://127.0.0.1:{port}"}, True),
        ({"Origin": "http://evil.example"}, False),
        ({"Origin": "null"}, False),
        ({"Origin": "http://127.0.0.1:1"}, False),
        ({"Origin": "https://po.example", "Host": "po.example"}, True),
        ({"Origin": "https://po.example", "X-Forwarded-Host": "po.example"}, True),
        ({"Origin": "https://po.example", "Sec-Fetch-Site": "same-origin"}, True),
        ({"Origin": "http://evil.example", "Sec-Fetch-Site": "cross-site"}, False),
    ],
)
def test_another_site_cannot_change_anything(server: int, headers: dict[str, str], accepted: bool) -> None:
    headers = {name: value.format(port=server) for name, value in headers.items()}
    for method in ("POST", "DELETE"):
        assert (_request(server, method, "/", headers=headers)[0] < 300) == accepted
    assert _request(server, "GET", "/", headers=headers)[0] == 200


# --- po_service.py --------------------------------------------------------------


@pytest.fixture
def po(tmp_path: Path) -> Iterator[tuple[int, subprocess.Popen[str]]]:
    """The service on a copy of the repository, so that its state files stay out of it."""
    pytest.importorskip("fastapi")
    copy = tmp_path / "po"
    ignored = shutil.ignore_patterns(".git", ".venv", "venv", "tests", "__pycache__", "*.json", "pids", "dumps")
    shutil.copytree(ROOT, copy, ignore=ignored)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "po_service.py", "--listen-host", "127.0.0.1", "--listen-port", str(port)],
        cwd=copy, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            assert process.poll() is None and time.monotonic() < deadline, process.communicate(timeout=5)[0]
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        yield port, process
    finally:
        process.kill()
        process.communicate()


def test_the_unified_service(po: tuple[int, subprocess.Popen[str]]) -> None:
    port, process = po
    assert json.loads(_request(port, "GET", "/healthz")[2]) == {"status": "ok"}
    status, headers, page = _request(port, "GET", "/")
    assert status == 200 and headers["Content-Type"].startswith("text/html") and b"</html>" in page
    for path in ("mms/subscriptions", "mms/recents", "mms/commands", "goose/streams", "goose/recent", "sv/flows",
                 "sv/flows/recents", "stress/status", "stress/hosts"):
        status, headers, body = _request(port, "GET", f"/api/{path}")
        assert status == 200 and headers["Content-Type"].startswith("application/json"), path
        json.loads(body)
    assert _request(port, "GET", "/api/svview/data")[0] == 503  # no --svview-interface
    assert _request(port, "GET", "/api/gooselistener/status")[0] == 503
    assert _request(port, "GET", "/api/none")[0] == 404
    for path in ("mms/subscriptions", "mms/commands", "goose/streams", "sv/flows", "stress/connect"):
        assert _request(port, "POST", f"/api/{path}", b"{")[0] in (400, 422), path
    foreign = {"Origin": "http://evil.example"}
    assert _request(port, "DELETE", "/api/sv/flows", headers=foreign)[0] == 403

    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("GET", "/api/mms/logs")  # stays open: the stop must not wait for it
    events = connection.getresponse()
    assert re.fullmatch(rb"id: \w+-\d+\n", events.readline())
    process.send_signal(signal.SIGTERM)
    output = process.communicate(timeout=15)[0]
    connection.close()
    assert process.returncode == 0 and "Traceback" not in output, output


def test_the_log_resumes_after_the_last_event(po: tuple[int, subprocess.Popen[str]]) -> None:
    port, _ = po

    def first_events(last: str | None, count: int) -> list[tuple[str, str]]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/api/mms/logs", headers={"Last-Event-ID": last} if last else {})
        response = connection.getresponse()
        events: list[tuple[str, str]] = []
        while len(events) < count:
            line = response.readline().decode()
            if line.startswith("id: "):
                events.append((line[4:].strip(), response.readline().decode()[6:].strip()))
        connection.close()
        return events

    (first, line), = first_events(None, 1)
    assert line
    _request(port, "POST", "/api/mms/subscriptions", json.dumps(
        {"id": "s", "ied_host": "127.0.0.1", "ied_port": 1, "domain": "D"}).encode())
    (after, _), = first_events(first, 1)
    boot, seq = first.split("-")
    assert after == f"{boot}-{int(seq) + 1}"
    assert first_events("other-99999", 1)[0][0] == first  # another run of the service: from the start
