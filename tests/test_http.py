# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The HTTP layer the services share."""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler

import pytest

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
