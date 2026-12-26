# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""processbus_capture: one AF_PACKET capture shared by GOOSE and SV (Linux, root)."""

from __future__ import annotations

import queue
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable

import pytest

import processbus_capture

DST = bytes.fromhex("010ccd010001")
SRC = bytes.fromhex("020000000001")


def _frame(ethertype: int, vlan: int | None = None, body: bytes = b"\x00\x01\x00\x08\x00\x00\x00\x00") -> bytes:
    tag = struct.pack("!HH", 0x8100, (4 << 13) | vlan) if vlan is not None else b""
    return DST + SRC + tag + ethertype.to_bytes(2, "big") + body


linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="AF_PACKET is Linux only")


def _raw_sender() -> socket.socket:
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)  # type: ignore[attr-defined]
    except PermissionError:
        pytest.skip("needs CAP_NET_RAW")
    sock.bind(("lo", 0))
    return sock


@linux_only
def test_processbus_capture_on_lo() -> None:
    from processbus_capture import ProcessbusCapture

    sender = _raw_sender()
    mux = ProcessbusCapture("lo")
    goose: list[bytes] = []
    sv: list[bytes] = []
    done = threading.Event()

    def on_goose(_ts: float, raw: bytes) -> None:
        goose.append(raw)

    def on_sv(_header: object, raw: bytes, _ts: float) -> None:
        sv.append(raw)
        done.set()

    unsubscribe_goose = mux.subscribe_goose(on_goose)
    unsubscribe_sv = mux.subscribe_sv(on_sv)
    try:
        deadline = time.time() + 5
        while mux.stats()["bpf_mode"] != "goose+sv" and time.time() < deadline:
            time.sleep(0.02)
        with sender:
            sender.send(_frame(0x88B8, vlan=305))
            sender.send(_frame(0x0800))
            sender.send(_frame(0x88BA, vlan=105))
            assert done.wait(5)
        time.sleep(0.1)
        assert goose == [_frame(0x88B8, vlan=305)] and sv == [_frame(0x88BA, vlan=105)]
        stats = mux.stats()
        assert stats["goose_packets"] == 1 and stats["sv_packets"] == 1
    finally:
        unsubscribe_sv()
        unsubscribe_goose()


@linux_only
def test_processbus_capture_lets_sv_through_only_for_an_sv_subscriber() -> None:
    from processbus_capture import ProcessbusCapture

    sender = _raw_sender()
    mux = ProcessbusCapture("lo")
    goose: list[bytes] = []
    unsubscribe_goose = mux.subscribe_goose(lambda _ts, raw: goose.append(raw))

    def wait_mode(mode: str) -> None:
        deadline = time.time() + 5
        while mux.stats()["bpf_mode"] != mode and time.time() < deadline:
            time.sleep(0.02)
        assert mux.stats()["bpf_mode"] == mode

    try:
        with sender:
            wait_mode("goose")
            sender.send(_frame(0x88BA, vlan=105))
            sender.send(_frame(0x88B8, vlan=305))
            deadline = time.time() + 5
            while not goose and time.time() < deadline:
                time.sleep(0.02)
            assert mux.stats()["packets"] == 1  # the SV frame stayed in the kernel

            sv: list[bytes] = []
            unsubscribe_sv = mux.subscribe_sv(lambda _h, raw, _ts: sv.append(raw))
            wait_mode("goose+sv")
            sender.send(_frame(0x88BA, vlan=105))
            deadline = time.time() + 5
            while not sv and time.time() < deadline:
                time.sleep(0.02)
            unsubscribe_sv()
            assert sv == [_frame(0x88BA, vlan=105)]
    finally:
        unsubscribe_goose()


# --- threads and filter, with a socket that is a queue ------------------------


class _Capture:
    """Stands for the capture socket: gives the frames of ``feed``, blocks 20 ms without any."""

    feed: queue.SimpleQueue[bytes | Exception] = queue.SimpleQueue()
    made: list[_Capture] = []

    def __init__(self, _iface: str) -> None:
        self.closed = False
        self.modes: tuple[bool, bool] | None = None
        self.made.append(self)

    def set_modes(self, goose: bool, sv: bool) -> str:
        assert not self.closed
        self.modes = goose, sv
        return ""

    def next(self) -> tuple[float, bytes] | None:
        try:
            item = self.feed.get(timeout=0.02)
        except queue.Empty:
            return None
        if isinstance(item, Exception):
            raise item
        return time.time(), item

    def stats(self) -> tuple[int, int]:
        return 7, 1

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def capture(monkeypatch: pytest.MonkeyPatch) -> type[_Capture]:
    monkeypatch.setattr(_Capture, "feed", queue.SimpleQueue())
    monkeypatch.setattr(_Capture, "made", [])
    monkeypatch.setattr(processbus_capture, "_Capture", _Capture)
    return _Capture


def _wait(condition: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.005)


def test_a_new_subscriber_right_after_the_last_one_left(capture: type[_Capture]) -> None:
    mux = processbus_capture.ProcessbusCapture("x")
    for i in range(50):
        mux.subscribe_goose(lambda _ts, _raw: None)()  # subscribes and leaves
        time.sleep(0.001 * (i % 7))
    got: list[bytes] = []
    unsubscribe = mux.subscribe_goose(lambda _ts, raw: got.append(raw))
    _wait(lambda: [c.modes for c in capture.made if not c.closed] == [(True, False)])
    for _ in range(3):
        capture.feed.put(_frame(0x88B8))
    _wait(lambda: len(got) == 3)
    assert mux.stats()["running"]
    unsubscribe()
    _wait(lambda: all(c.closed for c in capture.made))
    assert not mux.stats()["running"]


def test_the_filter_follows_the_subscribers(capture: type[_Capture]) -> None:
    mux = processbus_capture.ProcessbusCapture("x")
    leave_goose = mux.subscribe_goose(lambda _ts, _raw: None)
    leave_sv = mux.subscribe_sv(lambda _header, _raw, _ts: None)
    _wait(lambda: capture.made[-1].modes == (True, True))
    with pytest.raises(RuntimeError):
        mux.subscribe_sv(lambda _header, _raw, _ts: None)
    leave_goose()
    _wait(lambda: capture.made[-1].modes == (False, True))
    leave_sv()
    assert len(capture.made) == 1


def test_a_capture_that_fails_is_opened_again(capture: type[_Capture]) -> None:
    mux = processbus_capture.ProcessbusCapture("x")
    got: list[bytes] = []
    unsubscribe = mux.subscribe_goose(lambda _ts, raw: got.append(raw))
    capture.feed.put(OSError("Network is down"))
    _wait(lambda: len(capture.made) == 2 and capture.made[1].modes == (True, False))
    assert capture.made[0].closed
    capture.feed.put(_frame(0x88B8))
    _wait(lambda: len(got) == 1)
    assert mux.stats()["loop_errors"] == 1 and mux.stats()["last_error"] is None
    unsubscribe()


def test_a_slow_handler_fills_its_queue_and_the_losses_are_counted(
    capture: type[_Capture], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(processbus_capture, "GOOSE_QUEUE_MAX", 2)
    mux = processbus_capture.ProcessbusCapture("x")
    release = threading.Event()
    got: list[bytes] = []

    def slow(_ts: float, raw: bytes) -> None:
        release.wait(5)
        got.append(raw)

    unsubscribe = mux.subscribe_goose(slow)
    for _ in range(6):
        capture.feed.put(_frame(0x88B8))
    _wait(lambda: mux.stats()["goose_packets"] == 6)
    drops = mux.stats()["goose_queue_drops"]
    assert drops in (3, 4)  # one frame is with the handler, or still in the queue
    release.set()
    _wait(lambda: len(got) == 6 - drops)
    unsubscribe()
