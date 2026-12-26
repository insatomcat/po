# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Stress tests: with a stress-ng, a perf and an ssh that are shell scripts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from stress import remote_ops, stress_api, stress_service

STRESS_NG = """#!/bin/sh
timeout=1000
while [ $# -gt 0 ]; do
  case "$1" in
    --timeout) timeout="${2%s}"; shift;;
  esac
  shift
done
n=0
while [ $n -lt $((timeout * 20)) ]; do sleep 0.05; n=$((n + 1)); done
"""

# ssh [options] -- user@host [command...]; a host named "slow" does not answer.
SSH = """#!/bin/sh
echo "$*" >> "$SSH_LOG"
control=no
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
  [ "$1" = "-O" ] && control=yes
  shift
done
[ $control = yes ] && exit 0
shift
case "$1" in *@slow) sleep 3; exit 255;; esac
shift
[ $# -gt 0 ] || exit 0
[ "$1" = python3 ] && shift && exec "$PYTHON" "$@"
"""


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in {"stress-ng": STRESS_NG, "perf": "#!/bin/sh\nexec sleep 100\n", "ssh": SSH}.items():
        (bin_dir / name).write_text(text, encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("SSH_LOG", str(tmp_path / "ssh.log"))
    monkeypatch.setenv("PYTHON", sys.executable)
    work = tmp_path / "work"
    monkeypatch.setattr(remote_ops, "WORK_DIR", work)
    for name, file in {"LOG_FILE": "stress-ng.log", "SPEC_FILE": "spec.json", "PERF_FILE": "perf.csv"}.items():
        monkeypatch.setattr(remote_ops, name, work / file)
    monkeypatch.setattr(stress_service, "HOSTS_PATH", tmp_path / "hosts.json")
    monkeypatch.setattr(stress_service, "_MANAGER", None)
    yield tmp_path
    stress_service.get_stress_manager().shutdown()
    remote_ops._stop_stress()


def _api(method: str, path: str, body: object = None, query: str = "") -> tuple[int, dict]:
    status, answer = stress_api.handle_stress(
        path, method, None if body is None else json.dumps(body).encode(), query)
    return int(status), answer


def _wait(condition: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.02)


@pytest.mark.parametrize("workload", ["cpu", "cache"])
def test_a_local_test_ends_by_itself(host: Path, workload: str) -> None:
    assert _api("POST", "/connect", {"host": "localhost"})[0] == 200
    status, answer = _api("POST", "/start", {"cpus": [0], "workloads": [workload], "timeout_s": 1})
    assert status == 200 and answer["current"]["running"]
    perf_pid = answer["current"]["stress"]["perf_pid"]
    assert (perf_pid is not None) == (workload == "cache")
    assert _api("GET", "/status")[1]["current"]["running"]
    _wait(lambda: not _api("GET", "/status")[1]["current"]["running"])
    assert perf_pid is None or not remote_ops._pid_alive(perf_pid)
    assert not remote_ops.SPEC_FILE.exists()


def test_stop_kills_the_test_and_perf(host: Path) -> None:
    _api("POST", "/connect", {"host": "localhost"})
    stress = _api("POST", "/start", {"cpus": [0], "workloads": ["cache"]})[1]["current"]["stress"]
    pids = [*stress["pids"], stress["perf_pid"]]
    assert all(map(remote_ops._pid_alive, pids))
    assert _api("POST", "/stop")[0] == 200
    assert not any(map(remote_ops._pid_alive, pids))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc")
def test_a_later_process_with_the_same_pid_is_left_alone(host: Path) -> None:
    other = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        remote_ops._check_work_dir(create=True)
        remote_ops.SPEC_FILE.write_text(json.dumps({"pids": [other.pid], "starts": {str(other.pid): "1"}}))
        assert remote_ops._current_stress() is None
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()


@pytest.mark.parametrize("trap", ["open", "link"])
def test_a_directory_prepared_by_someone_else_is_refused(host: Path, trap: str) -> None:
    work = remote_ops.WORK_DIR
    if trap == "open":
        work.mkdir()
        work.chmod(0o777)
    else:
        (host / "elsewhere").mkdir(mode=0o700)
        work.symlink_to(host / "elsewhere")
    result = remote_ops.dispatch("start", {"cpus": [0]})
    assert "not a private directory" in result["error"]
    (work / "spec.json").write_text(json.dumps({"pids": [os.getpid()]}))
    assert remote_ops._current_stress() is None


def test_over_ssh(host: Path) -> None:
    status, answer = _api("POST", "/connect", {"host": "node1", "user": "admin", "password": "secret"})
    assert status == 200, answer
    assert answer["current"]["connected"] and "secret" not in json.dumps(answer)
    key = answer["current"]["key"]
    assert _api("GET", "/status", query=f"key={key.replace('@', '%40')}")[1]["current"]["key"] == key
    assert _api("GET", "/status", query="key=unknown")[1]["current"] is None
    log = (host / "ssh.log").read_text()
    assert "-- admin@node1 python3 - probe" in log
    sockets = {word for line in log.splitlines() for word in line.split() if word.endswith(".sock")}
    directory = Path(sockets.pop()).parent
    assert not sockets and directory.stat().st_mode & 0o077 == 0
    assert _api("POST", "/disconnect", {"key": key})[1]["sessions"] == []


def test_a_node_that_does_not_answer_leaves_the_others_alone(host: Path) -> None:
    _api("POST", "/connect", {"host": "localhost"})
    slow = threading.Thread(target=_api, args=("POST", "/connect", {"host": "slow"}))
    slow.start()
    time.sleep(0.3)
    start = time.monotonic()
    assert _api("GET", "/status", query="key=root%40localhost:22")[1]["current"]["connected"]
    assert _api("GET", "/hosts")[0] == 200
    assert time.monotonic() - start < 1.5
    slow.join()


@pytest.mark.parametrize(
    ("path", "body"),
    [("/connect", {"host": ""}), ("/connect", {"host": "-oProxyCommand=id"}), ("/connect", {"host": "a b"}),
     ("/connect", {"host": "h", "user": "-oProxyCommand=id"}), ("/connect", {"host": "h", "port": "x"}),
     ("/hosts", {"hosts": [{"host": "h", "port": 0.5}]}), ("/hosts", {"hosts": ["h"]}), ("/hosts", []),
     ("/start", {"cpus": 3}), ("/start", {"cpus": ["a"]}), ("/start", {"cpus": [0], "cpu_load": 101}),
     ("/start", {"cpus": [0], "timeout_s": "x"})],
)
def test_invalid_bodies(host: Path, path: str, body: object) -> None:
    assert _api("POST", path, body)[0] == 400


def test_nodes_are_saved(host: Path) -> None:
    node = {"id": "n", "name": "n", "host": "node1", "port": 2222, "user": "admin", "identity": ""}
    assert _api("PUT", "/hosts", {"hosts": [node]})[1]["hosts"] == [node]
    assert stress_service.StressManager().hosts() == [node]
    (host / "hosts.json").write_text('[{"host": "h", "port": "x"}]', encoding="utf-8")
    assert stress_service.StressManager().hosts()[0]["host"] == "localhost"
    assert (host / "hosts.json.unreadable").exists()
