# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The GOOSE Listener analysis: what it reports, from frames given with their receive time."""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

import goose_listener_service as gls
import goose_ring_pcap
import processbus_capture
from goose_listener_api import handle_goose_listener
from iec_data import BoolData

REF, GO_ID = "IED01LD0/LLN0$GO$CB_1_DEP5", "GO_1"
FLOW = {"name": "f", "svid": "IED01_SV_DEP5", "fault": True, "fault_cycle_s": 4, "fault_smpcnt": 0, "fault_offset_s": 0}
T0 = 1_800_000_000.0  # a multiple of the cycle


class FakeSubscriber:
    """Runs until told to stop, without a capture."""

    alive: list[FakeSubscriber] = []

    def __init__(self, iface: str, callback: Callable[[object], None]) -> None:
        self.callback = callback

    def run_until(self, should_stop: Callable[[], bool]) -> None:
        FakeSubscriber.alive.append(self)
        try:
            while not should_stop():
                time.sleep(0.005)
        finally:
            FakeSubscriber.alive.remove(self)

    @staticmethod
    def stats() -> dict:
        return {"queue_size": 0, "drops": 0, "packets": 0}


class FakeBus:
    def __init__(self) -> None:
        self.counters = {"running": True, "packets": 1, "kernel_drop": 0, "goose_queue_drops": 0, "sv_queue_drops": 0}

    def stats(self) -> dict:
        return dict(self.counters)

    def snapshot_goose_ring(self) -> list:
        return [(T0, b"\x00" * 60)]

    def enable_goose_ring(self, _window: float) -> None: ...
    def disable_goose_ring(self) -> None: ...
    def goose_ring_stats(self) -> dict:
        return {}


@pytest.fixture
def bus(monkeypatch: pytest.MonkeyPatch) -> FakeBus:
    fake = FakeBus()
    monkeypatch.setattr(processbus_capture.ProcessbusCapture, "get", classmethod(lambda _cls, _iface: fake))
    return fake


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The time of the service, set by the test."""
    now = SimpleNamespace(value=T0)
    monkeypatch.setattr(gls, "time", SimpleNamespace(time=lambda: now.value, strftime=time.strftime))
    return now


@pytest.fixture
def manager(
    bus: FakeBus, clock: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[gls.GooseListenerManager]:
    monkeypatch.setattr(gls, "GooseSubscriber", FakeSubscriber)
    monkeypatch.setattr(gls, "DUMPS_DIR", tmp_path / "dumps")
    monkeypatch.setattr(gls, "ANALYSIS_STATE_PATH", tmp_path / "state.json")
    monkeypatch.setattr(gls, "_sv_flows_getter", lambda: [FLOW])
    mgr = gls.GooseListenerManager(iface="lo")
    monkeypatch.setattr(gls, "_manager", mgr)
    yield mgr
    mgr._capture_stop.set()
    _wait(lambda: not FakeSubscriber.alive)


def _wait(condition: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.005)


def _start(mgr: gls.GooseListenerManager) -> None:
    assert mgr.start_analysis([gls.AnalysisTarget(gocb_ref=REF, go_id=GO_ID)]) is None


def _frame(ts: float, st_num: int, trip: bool | None, sq_num: int = 0) -> SimpleNamespace:
    data = [] if trip is None else [BoolData(trip)]
    pdu = SimpleNamespace(gocb_ref=REF, go_id=GO_ID, st_num=st_num, sq_num=sq_num, all_data=data)
    return SimpleNamespace(ts_rx=ts, app_id=1, pdu=pdu)


def _problems(mgr: gls.GooseListenerManager) -> list[dict]:
    return mgr.analysis_status()["problems"]


def test_a_trip_more_than_half_a_cycle_late_is_reported(manager: gls.GooseListenerManager) -> None:
    _start(manager)
    manager._on_frame(_frame(T0 + 1, 1, False, sq_num=5))
    manager._on_frame(_frame(T0 + 4 + 0.024, 2, True))
    manager._on_frame(_frame(T0 + 6 + 0.1, 3, False))
    manager._on_frame(_frame(T0 + 8 + 3.2, 4, True))
    problem, = _problems(manager)
    assert problem["kind"] == "delay_exceeded" and problem["delta_net_ms"] == pytest.approx(3200.0, abs=0.01)
    assert problem["dump_id"]


def test_a_frame_without_data_is_no_error(manager: gls.GooseListenerManager) -> None:
    _start(manager)
    manager._on_frame(_frame(T0 + 1, 1, True, sq_num=5))
    manager._on_frame(_frame(T0 + 2, 2, None))
    manager._on_frame(_frame(T0 + 4.024, 3, True))
    assert manager._last_trip_ts  # the last one is a trip again


def test_a_relay_silent_from_the_start_is_reported(manager: gls.GooseListenerManager, clock: SimpleNamespace) -> None:
    clock.value = T0 + 0.5
    _start(manager)
    clock.value = T0 + 4.9  # within the grace time of the first fault
    assert _problems(manager) == []
    clock.value = T0 + 10.0
    problems = _problems(manager)
    assert [p["ts_expected"] for p in problems] == [T0 + 8, T0 + 4]
    assert all(p["kind"] == "missing" and "No trip since the start" in p["message"] for p in problems)
    assert problems[0]["trip_prev_ts"] is None


def test_a_trip_that_is_the_first_frame_of_a_stream_is_not_missing(
    manager: gls.GooseListenerManager, clock: SimpleNamespace
) -> None:
    # Nothing before it to compare with: this frame cannot tell a trip, nor that one is missing.
    clock.value = T0 + 3.2
    _start(manager)
    manager._on_frame(_frame(T0 + 4.022, 7, True))
    clock.value = T0 + 7.9
    assert _problems(manager) == []
    manager._on_frame(_frame(T0 + 4.3, 8, False))
    manager._on_frame(_frame(T0 + 8.022, 9, True))
    clock.value = T0 + 20.0
    assert [p["ts_expected"] for p in _problems(manager)] == [T0 + 16, T0 + 12]


def test_a_relay_that_sends_no_trip_is_reported_from_its_first_frame(
    manager: gls.GooseListenerManager, clock: SimpleNamespace
) -> None:
    clock.value = T0 + 3.2
    _start(manager)
    manager._on_frame(_frame(T0 + 4.5, 7, False, sq_num=9))
    clock.value = T0 + 9.5
    problem, = _problems(manager)
    assert problem["ts_expected"] == T0 + 8 and "No trip since the start" in problem["message"]
    manager.reset_session()
    manager._on_frame(_frame(T0 + 10, 7, False, sq_num=12))
    clock.value = T0 + 15.0
    assert [p["ts_expected"] for p in _problems(manager)] == [T0 + 12]


def test_missing_trips_are_reported_without_a_page_open(
    manager: gls.GooseListenerManager, clock: SimpleNamespace
) -> None:
    _start(manager)
    manager._on_frame(_frame(T0 + 1, 1, False, sq_num=5))
    manager._on_frame(_frame(T0 + 4, 2, True))
    clock.value = T0 + 17.5  # nobody asks for the state: the capture thread looks at the clock
    _wait(lambda: len(manager._problems_ram) == 3)
    assert [p["ts_expected"] for p in manager._problems_ram] == [T0 + 8, T0 + 12, T0 + 16]

    manager.clear_problems()
    manager._on_frame(_frame(T0 + 18, 3, False))
    manager._on_frame(_frame(T0 + 28, 4, True))  # 20 and 24 are missing too, the others were already seen
    assert [p["ts_expected"] for p in manager._problems_ram] == [T0 + 20, T0 + 24]


def test_two_streams_with_the_same_go_id_are_told_apart() -> None:
    problem = {"kind": "missing", "go_id": "X", "ts_expected": 4.0}
    keys = {gls._problem_identity_key({**problem, "gocb_ref": ref}) for ref in ("A", "B")}
    assert len(keys) == 2


def test_the_problem_list_is_bounded(manager: gls.GooseListenerManager, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gls, "MAX_PROBLEMS", 10)
    for n in range(25):
        manager._accumulate_problems([{"kind": "missing", "gocb_ref": "A", "go_id": "X", "ts_expected": float(n)}])
    status = manager.analysis_status()
    assert status["problem_count"] == 25 and len(status["problems"]) == 10
    assert len(manager._problem_identity_keys) == 10
    assert "25 problem(s) (session), the last 10 below" in manager.export_problems_txt()


def test_frames_lost_by_the_shared_capture_make_the_measure_unreliable(
    manager: gls.GooseListenerManager, bus: FakeBus
) -> None:
    _start(manager)
    assert manager.analysis_status()["capture"]["reliable"]
    bus.counters["goose_queue_drops"] = 3
    capture = manager.analysis_status()["capture"]
    assert not capture["reliable"] and "3 frame(s) lost" in capture["invalid_reason"]


def test_the_capture_runs_after_quick_stops_and_starts(manager: gls.GooseListenerManager) -> None:
    for _ in range(50):
        _start(manager)
        manager.stop_analysis()
    threads = [threading.Thread(target=_start, args=(manager,)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    _wait(lambda: len(FakeSubscriber.alive) == 1)
    assert manager.status()["capture_running"] and FakeSubscriber.alive == [manager._subscriber]


def test_dumps_of_earlier_runs_count_and_survive_a_clear(
    manager: gls.GooseListenerManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gls, "MAX_RING_DUMPS", 3)
    for n in range(3):
        path = tmp_path / "dumps" / f"old{n}.pcap"
        goose_ring_pcap.write_pcap(path, [(T0, b"x")], problem={"kind": "missing", "go_id": "X"}, dump_id=f"old{n}")
        os.utime(path, (n, n))
    manager.find_earlier_dumps()
    assert [d["dump_id"] for d in manager.list_ring_dumps()["dumps"]] == ["old2", "old1", "old0"]
    assert manager.list_ring_dumps()["dumps"][0]["reason"] == "missing"

    manager._accumulate_problems([{"kind": "missing", "gocb_ref": "A", "go_id": "é", "ts_expected": 4.0}])
    dumps = manager.list_ring_dumps()["dumps"]
    assert [d["dump_id"] for d in dumps[1:]] == ["old2", "old1"]
    assert sorted(p.name for p in (tmp_path / "dumps").glob("old*")) == [
        "old1.meta.json", "old1.pcap", "old2.meta.json", "old2.pcap"]
    from urllib.parse import quote

    assert handle_goose_listener(f"/analysis/dumps/{quote(dumps[0]['dump_id'])}/pcap", "GET", None)[0] == 200

    manager.clear_problems()
    assert [d["dump_id"] for d in manager.list_ring_dumps()["dumps"]] == ["old2", "old1"]


@pytest.mark.parametrize(
    ("path", "body"),
    [("/scan", {"duration_s": "abc"}), ("/analysis/problems", {"threshold_ms": "x"}),
     ("/analysis/problems", {"threshold_ms": -1}), ("/analysis/problems", {"threshold_ms": float("nan")}),
     ("/analysis/start", []), ("/analysis/filter", {"event_filter": "?"})],
)
def test_invalid_bodies(manager: gls.GooseListenerManager, path: str, body: object) -> None:
    assert handle_goose_listener(path, "POST", json.dumps(body).encode())[0] == 400


def test_the_analysis_survives_a_restart(manager: gls.GooseListenerManager, tmp_path: Path) -> None:
    _start(manager)
    again = gls.GooseListenerManager(iface="lo")
    again.restore_analysis_if_needed()
    assert again._mode == "analyze" and list(again._targets) == [(REF, GO_ID)]
    again._capture_stop.set()
    (tmp_path / "state.json").write_text("{", encoding="utf-8")
    gls.GooseListenerManager(iface="lo").restore_analysis_if_needed()
    assert (tmp_path / "state.json.unreadable").exists()
