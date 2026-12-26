# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""SV flows: start, stop, adoption after a restart of the service, bodies to refuse.

The sender is a shell script that takes the command line of rt_sender.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
import sv_api  # noqa: E402
import sv_service  # noqa: E402

SENDER = """#!/bin/sh
case "$*" in
  *REFUSED*) echo "starting"; echo "interface eth9: No such device" >&2; exit 3;;
  *DEAF*) trap '' TERM;;
  *DIES*) sleep 0.7; echo "socket closed"; exit 1;;
esac
while :; do sleep 0.05; done
"""


@pytest.fixture(autouse=True)
def flows_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    sender = tmp_path / "rt_sender"
    sender.write_text(SENDER, encoding="utf-8")
    sender.chmod(0o755)
    monkeypatch.setattr(sv_service, "SV_SENDER", "rt_sender")
    monkeypatch.setattr(sv_service, "RT_SENDER_PATH", sender)
    monkeypatch.setattr(sv_service, "_SEAPATH_ALLOC_AVAILABLE", False)
    monkeypatch.setattr(sv_service, "_find_free_isolated_cpu", lambda _reserved: None)
    monkeypatch.setattr(sv_service, "PIDS_DIR", tmp_path / "pids")
    monkeypatch.setattr(sv_service, "CONFIG_PATH", tmp_path / "flows.json")
    monkeypatch.setattr(sv_service, "RECENTS_PATH", tmp_path / "recents.json")
    monkeypatch.setattr(sv_service, "STOP_TIMEOUT_S", 0.5)
    sv_service.flows.clear()
    sv_service.recents.clear()
    yield tmp_path
    for fr in sv_service.flows.values():
        sv_service.stop_flow_process(fr)
    sv_service.flows.clear()


def _flow(name: str = "f1", **fields: object) -> dict:
    base: dict[str, object] = dict(name=name, interface="eth1", src_mac="02:00:00:00:00:01",
                                   dst_mac="01:0c:cd:04:00:01", svid="IED01_SV1", appid=0x4000, conf_rev=1)
    return {**base, **fields}


def _api(method: str, path: str, body: object = None) -> tuple[int, dict | list]:
    return sv_api.handle_sv(path, method, None if body is None else json.dumps(body).encode())


def _pid(name: str = "f1") -> int:
    pid = sv_service.flows[name].pid
    assert pid is not None
    return pid


def _forget() -> None:
    """The service stops: the flows go on, only the files remain."""
    for fr in sv_service.flows.values():
        fr.proc = None
    sv_service.flows.clear()


def _alive(pid: int) -> bool:
    return sv_service._process_identity(pid) is not None


def test_life_of_a_flow(flows_dir: Path) -> None:
    status, flow = _api("POST", "/flows", _flow("flow é/1"))
    assert status == 201 and flow["running"] and flow["last_error"] is None  # type: ignore[call-overload]
    path = "/flows/flow%20%C3%A9%2F1"
    assert _api("GET", path)[0] == 200
    assert _api("POST", "/flows", _flow("flow é/1"))[0] == 409

    pid = _pid("flow é/1")
    status, flow = _api("PUT", path, _flow("another name", conf_rev=2))
    assert status == 200 and (flow["name"], flow["conf_rev"]) == ("flow é/1", 2)  # type: ignore[call-overload]
    assert not _alive(pid) and list(sv_service.flows) == ["flow é/1"]

    pid = _pid("flow é/1")
    assert _api("DELETE", path) == (200, {"status": "ok"})
    assert not _alive(pid) and _api("GET", "/flows") == (200, [])
    assert [r["name"] for r in _api("GET", "/flows/recents")[1]] == ["flow é/1"]  # type: ignore[call-overload]
    assert _api("PUT", "/flows/unknown", _flow())[0] == 404


def test_files_stay_in_their_directory_one_per_flow(flows_dir: Path) -> None:
    for name in ("a b", "a_b", "../../evil", "x" * 300):
        assert _api("POST", "/flows", _flow(name))[0] == 201
    assert len(list((flows_dir / "pids").glob("*.pid"))) == 4
    assert len(list((flows_dir / "pids").glob("*.log"))) == 4
    assert not list(flows_dir.parent.glob("evil*"))


def test_a_sender_that_cannot_start_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sv_service, "START_CHECK_S", 5.0)  # a busy machine takes its time to start it
    status, answer = _api("POST", "/flows", _flow(svid="REFUSED"))
    assert status == 500
    assert "exit code 3" in answer["detail"] and "No such device" in answer["detail"]  # type: ignore[call-overload]
    assert sv_service.flows == {}


def test_a_refused_change_keeps_the_previous_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    _api("POST", "/flows", _flow())
    monkeypatch.setattr(sv_service, "START_CHECK_S", 2.5)
    status, answer = _api("PUT", "/flows/f1", _flow(svid="REFUSED"))
    assert status == 500 and "previous configuration is kept" in answer["detail"]  # type: ignore[call-overload]
    state = _api("GET", "/flows/f1")[1]
    assert state["running"] and state["svid"] == "IED01_SV1"  # type: ignore[call-overload]


def test_a_sender_that_dies_later_is_shown_and_can_be_restarted() -> None:
    assert _api("POST", "/flows", _flow(svid="DIES"))[0] == 201
    deadline = time.time() + 5
    while sv_service.flows["f1"].running and time.time() < deadline:
        time.sleep(0.05)
    state = _api("GET", "/flows/f1")[1]
    assert not state["running"] and "socket closed" in state["last_error"]  # type: ignore[call-overload]
    assert _api("POST", "/flows", _flow())[0] == 201  # the Restart button of the recent flows


@pytest.mark.parametrize("old_pidfile", [False, True])
def test_a_running_sender_is_adopted(flows_dir: Path, old_pidfile: bool) -> None:
    _api("POST", "/flows", _flow())
    pid = _pid()
    if old_pidfile:  # written by an earlier version
        (flows_dir / "pids" / "f1.pid").write_text(str(pid), encoding="utf-8")
    _forget()
    sv_service.init_flows()
    fr = sv_service.flows["f1"]
    assert (fr.proc, fr.pid, fr.running) == (None, pid, True)


@pytest.mark.parametrize("old_pidfile", [False, True])
def test_another_process_with_the_same_pid_is_left_alone(flows_dir: Path, old_pidfile: bool) -> None:
    other = subprocess.Popen(["sleep", "30"])
    try:
        _api("POST", "/flows", _flow())
        sender = _pid()
        saved = str(other.pid) if old_pidfile else json.dumps({"pid": other.pid, "identity": "an earlier boot:1"})
        (flows_dir / "pids" / "f1.pid").write_text(saved, encoding="utf-8")
        _forget()
        os.kill(sender, signal.SIGKILL)
        sv_service.init_flows()
        assert _pid() != other.pid and sv_service.flows["f1"].running
        assert _api("DELETE", "/flows")[0] == 200
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()


def test_a_sender_that_ignores_sigterm_is_killed() -> None:
    _api("POST", "/flows", _flow(svid="DEAF"))
    pid = _pid()
    _forget()
    sv_service.init_flows()  # adopted: this service is not its parent any more
    assert _api("DELETE", "/flows/f1")[0] == 200
    assert not _alive(pid)


@pytest.mark.parametrize(
    "fields",
    [{"vlan_id": 5000}, {"vlan_priority": 8}, {"smp_synch": 3}, {"svid": "--dump"}, {"svid": ""}, {"svid": "é"},
     {"interface": "--help"}, {"interface": "../x"}, {"src_mac": "02:00"}, {"name": "recents"}, {"name": " "},
     {"freq_hz": float("nan")}, {"seapath_scheduler": "BATCH"}, {"seapath_priority": 0},
     {"seapath_cpu_cores": "4;reboot"}, {"seapath_isolation": "none"}, {"appid": 70000}],
)
def test_invalid_flows_are_refused(fields: dict[str, object]) -> None:
    assert _api("POST", "/flows", _flow(**fields))[0] == 422
    assert sv_service.flows == {}


@pytest.mark.parametrize("content", ["{", "[]", '{"flows": 3}', '{"flows": [3, {"name": "x"}]}'])
def test_a_state_file_it_cannot_read_does_not_stop_the_service(flows_dir: Path, content: str) -> None:
    for name in ("flows.json", "recents.json"):
        (flows_dir / name).write_text(content, encoding="utf-8")
    sv_service.init_flows()
    assert sv_service.flows == {} and sv_service.recents == []
    assert (flows_dir / "flows.json.unreadable").read_text(encoding="utf-8") == content


def test_the_log_of_a_flow_is_bounded(flows_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sv_service, "LOG_MAX_BYTES", 1000)
    monkeypatch.setattr(sv_service, "LOG_KEPT_BYTES", 100)
    log = flows_dir / "pids" / "f1.log"
    log.parent.mkdir()
    log.write_text("a line of the past\n" * 100, encoding="utf-8")
    _api("POST", "/flows", _flow())
    assert 0 < log.stat().st_size <= 100


@pytest.mark.parametrize("scheduler, option", [("FIFO", ["-f", "80"]), ("RR", ["-r", "80"]), ("OTHER", ["-o", "0"])])
def test_the_fallback_follows_the_scheduler_and_shares_the_cpus(
    monkeypatch: pytest.MonkeyPatch, scheduler: str, option: list[str]
) -> None:
    launched: list[list[str]] = []
    real = subprocess.Popen

    def popen(cmd: list[str], **kwargs: object) -> object:
        launched.append(cmd)
        return real(cmd[cmd.index("chrt") + 3:], **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(sv_service, "Popen", popen)
    monkeypatch.setattr(sv_service, "_find_free_isolated_cpu", lambda reserved: min({4, 5, 6} - reserved))
    for name in ("f1", "f2", "f3"):  # faster than taskset pins them
        assert _api("POST", "/flows", _flow(name, seapath_scheduler=scheduler))[0] == 201
    assert [cmd[:3] for cmd in launched] == [["taskset", "-c", cpu] for cpu in ("4", "5", "6")]
    assert all(cmd[3:6] == ["chrt", *option] for cmd in launched)


def test_small_numbers_are_not_read_as_options() -> None:
    cfg = sv_service.FlowConfig(**_flow(phase_deg=-0.00001))  # type: ignore[arg-type]
    cmd = sv_service.build_rt_sender_cmd(cfg)
    assert cmd[cmd.index("--phase") + 1] == "-0.00001"


def test_the_standalone_service_has_the_same_routes() -> None:
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    with TestClient(sv_service.app) as client:
        assert client.post("/api/flows", json=_flow("a/b")).status_code == 201
        assert client.get("/api/flows/a%2Fb").json()["running"] is True
        assert client.put("/api/flows/a%2Fb", json=_flow(conf_rev=7)).json()["conf_rev"] == 7
        assert [f["name"] for f in client.get("/api/flows").json()] == ["a/b"]
        assert client.get("/api/flows/recents").json()[0]["name"] == "a/b"
        assert client.post("/api/flows", json=_flow("x", vlan_id=5000)).status_code == 422
        assert client.delete("/api/flows/a%2Fb").status_code == 200
        assert client.delete("/api/flows/a%2Fb").status_code == 404
        assert client.delete("/api/flows").status_code == 200


def test_svctl_prefixes(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    import svctl

    urls: list[str] = []

    def fake_urlopen(req: object, timeout: float) -> io.BytesIO:
        urls.append(f"{req.get_method()} {req.full_url}")  # type: ignore[attr-defined]
        return io.BytesIO(b"[]")

    monkeypatch.setattr(svctl, "urlopen", fake_urlopen)
    svctl.main(["list"])
    svctl.main(["--base-url", "http://h:7051/", "delete", "a b/c"])
    svctl.main(["--base-url", "http://h:80", "--standalone", "clear"])
    assert urls == ["GET http://127.0.0.1:7050/api/sv/flows", "DELETE http://h:7051/api/flows/a%20b%2Fc",
                    "DELETE http://h:80/api/flows"]
