# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The push to VictoriaMetrics: nothing is lost while it is away, and the caller never waits."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mms import victoriametrics_push as vm


class FakeVm:
    """An HTTP server whose answer the test chooses: a status, or None to close without one."""

    def __init__(self) -> None:
        self.answer: int | None = 204
        self.posts: list[list[str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                outer.posts.append(body.split("\n"))
                if outer.answer is None:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.close_connection = True
                    return
                self.send_response(outer.answer)
                self.end_headers()

            def log_message(self, *_args: object) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()


@pytest.fixture
def fake_vm(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeVm]:
    monkeypatch.setattr(vm._Batcher, "_instances", {})
    server = FakeVm()
    yield server
    server.server.shutdown()
    server.server.server_close()


def _wait(condition, timeout: float = 5.0) -> None:  # type: ignore[no-untyped-def]
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.01)


@pytest.mark.parametrize("failure", [None, 503, 429])
def test_lines_are_sent_again_after_a_failure(fake_vm: FakeVm, failure: int | None) -> None:
    fake_vm.answer = failure
    vm.push_lines(fake_vm.url, ["a 1", "b 2"], batch_interval_sec=0.05)
    _wait(lambda: fake_vm.posts)
    batcher = vm._Batcher._instances[fake_vm.url]
    _wait(lambda: batcher._error is not None)
    assert list(batcher._buffer) == ["a 1", "b 2"]
    fake_vm.answer = 204
    vm.push_lines(fake_vm.url, ["c 3"], batch_interval_sec=0.05)
    _wait(lambda: fake_vm.posts[-1] == ["a 1", "b 2", "c 3"])
    _wait(lambda: not batcher._buffer and batcher._error is None)


def test_refused_lines_are_not_sent_again(fake_vm: FakeVm) -> None:
    fake_vm.answer = 400
    vm.push_lines(fake_vm.url, ["bad"], batch_interval_sec=0.05)
    _wait(lambda: fake_vm.posts)
    time.sleep(0.2)
    assert fake_vm.posts == [["bad"]]


def test_an_interval_of_zero_sends_without_delay(fake_vm: FakeVm) -> None:
    vm.push_lines(fake_vm.url, ["a 1"], batch_interval_sec=0)
    _wait(lambda: fake_vm.posts == [["a 1"]], timeout=1.0)


def test_the_buffer_is_bounded(fake_vm: FakeVm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vm, "MAX_WAITING_LINES", 3)
    batcher = vm._Batcher(fake_vm.url, 60.0, 500)
    batcher.add(["1", "2"])
    batcher.add(["3", "4", "5"])
    assert batcher.flush() and fake_vm.posts == [["3", "4", "5"]]


def test_flush_all_sends_what_waits(fake_vm: FakeVm) -> None:
    vm.push_lines(fake_vm.url, ["last"], batch_interval_sec=60.0)
    vm.flush_all()
    assert fake_vm.posts == [["last"]]
