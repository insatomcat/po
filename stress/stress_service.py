# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Runs the stress tests (stress-ng) over SSH or locally."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import state_file

from . import remote_ops

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
HOSTS_PATH = ROOT / "hosts.json"
OPS_SOURCE = (ROOT / "remote_ops.py").read_bytes()

# Until nodes are saved in hosts.json, the only preset is the machine running po.
DEFAULT_HOSTS = [
    {"id": "localhost", "name": socket.gethostname().split(".")[0] or "localhost", "host": "localhost", "port": 22, "user": "root", "identity": ""},
]

HISTORY_MAX = 120

# ssh takes a word that begins with a dash for an option.
_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@\\-]*")
_HOST_RE = re.compile(r"[A-Za-z0-9_:\[][A-Za-z0-9_.:%\[\]-]*")


def session_key(user: str, host: str, port: int) -> str:
    return f"{user}@{host}:{int(port)}"


def _format_ssh_error(text: str, sess: StressSession | None = None) -> str:
    raw = (text or "").strip()
    lines = [
        ln.strip()
        for ln in raw.splitlines()
        if ln.strip() and "Warning:" not in ln and not ln.startswith("debug")
    ]
    msg = lines[-1] if lines else raw
    target = f"{sess.user}@{sess.host}" if sess else ""
    if "Permission denied" in msg:
        who = target or msg.split(":", 1)[0]
        return f"SSH authentication refused for {who} (public key or password)."
    if "Connection refused" in msg:
        port = sess.port if sess else 22
        host = sess.host if sess else ""
        return f"SSH refused on {host}:{port}."
    if "timed out" in msg.lower() or "Timeout" in msg:
        return f"SSH timeout to {target or msg}."
    if "Could not resolve" in msg or "Name or service not known" in msg:
        host = sess.host if sess else msg
        return f"Unknown host: {host}."
    if "No route to host" in msg:
        host = sess.host if sess else msg
        return f"No route to {host}."
    if not msg:
        return f"SSH failed to {target}." if target else "SSH failed."
    if target and target not in msg:
        return f"{target}: {msg}"
    return msg


def is_local_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in {"", "localhost", "127.0.0.1", "::1"}:
        return True
    try:
        names = {socket.gethostname().lower(), socket.getfqdn().lower()}
        names.add(socket.gethostname().split(".")[0].lower())
        names.add(socket.getfqdn().split(".")[0].lower())
        if h in names or h.split(".")[0] in names:
            return True
    except OSError:
        pass
    try:
        target_ips = {info[4][0] for info in socket.getaddrinfo(host, None)}
        local_ips = {"127.0.0.1", "::1"}
        try:
            local_ips.update(info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None))
        except OSError:
            pass
        if target_ips & local_ips:
            return True
    except OSError:
        pass
    return False


def _clean_host(item: Any) -> dict[str, Any] | None:
    """A saved node from its JSON; None without an address, ValueError when a field is wrong."""
    if not isinstance(item, dict):
        raise ValueError("a node must be a JSON object")
    host = str(item.get("host") or "").strip()
    if not host:
        return None
    name = str(item.get("name") or host).strip() or host
    user = str(item.get("user") or "root").strip() or "root"
    port = check_target(host, item.get("port"), user)
    return {
        "id": str(item.get("id") or name).strip() or name,
        "name": name,
        "host": host,
        "port": port,
        "user": user,
        "identity": str(item.get("identity") or "").strip(),
    }


def check_target(host: str, port: Any, user: str) -> int:
    """The port as a number; ValueError when ssh could not take this target."""
    if not _HOST_RE.fullmatch(host):
        raise ValueError(f"invalid node address: {host!r}")
    if not _USER_RE.fullmatch(user):
        raise ValueError(f"invalid user name: {user!r}")
    try:
        number = int(port or 22)
    except (TypeError, ValueError):
        number = 0
    if not 1 <= number <= 65535:
        raise ValueError(f"invalid port: {port!r}")
    return number


def _load_hosts() -> list[dict[str, Any]]:
    data = state_file.read_json(HOSTS_PATH, [])
    clean = []
    skipped = not isinstance(data, list)
    for item in data if isinstance(data, list) else []:
        try:
            host = _clean_host(item)
        except ValueError as exc:
            log.warning(f"[stress] Node of {HOSTS_PATH.name} skipped: {exc}")
            skipped = True
            continue
        if host:
            clean.append(host)
    if skipped:
        state_file.keep_copy(HOSTS_PATH)
    return clean or [dict(h) for h in DEFAULT_HOSTS]


def _pct(prev: tuple[int, int] | None, cur: tuple[int, int]) -> float | None:
    if not prev:
        return None
    d_idle = cur[0] - prev[0]
    d_total = cur[1] - prev[1]
    if d_total <= 0:
        return 0.0
    used = 1.0 - (d_idle / d_total)
    return round(max(0.0, min(100.0, used * 100.0)), 1)


@dataclass
class StressSession:
    key: str
    name: str
    host: str
    port: int
    user: str
    identity: str = ""
    password: str = field(default="", repr=False)
    local: bool = False
    control_path: str | None = None
    last_error: str | None = None
    connected: bool = False
    hostname: str = ""
    nproc: int = 0
    cpus: list[dict[str, Any]] = field(default_factory=list)
    vms: list[dict[str, Any]] = field(default_factory=list)
    actors: list[dict[str, Any]] = field(default_factory=list)
    isolated: list[int] = field(default_factory=list)
    housekeeping: list[int] = field(default_factory=list)
    unassigned_isolated: list[int] = field(default_factory=list)
    vm_cpus: list[int] = field(default_factory=list)
    occupied: list[int] = field(default_factory=list)
    available: list[int] = field(default_factory=list)
    non_vm: list[int] = field(default_factory=list)
    cpu_source: str = ""
    free_logical_label: str = ""
    stress_ng: str | None = None
    isolcpus: str = ""
    nohz_full: str = ""
    running: bool = False
    stress: dict[str, Any] | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    prev_counters: dict[int, tuple[int, int]] = field(default_factory=dict)
    prev_sys: dict[str, int] = field(default_factory=dict)
    prev_sys_ts: float = 0.0
    cache_unavailable: bool = False
    log_tail: str = ""
    connected_at: float = 0.0
    last_stats_at: float = 0.0
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)  # one operation at a time


# Two sessions may both be this machine (localhost and its name).
_LOCAL_LOCK = threading.Lock()


class StressManager:
    def __init__(self) -> None:
        # Guards the fields below, never held during an operation: a node that does
        # not answer must not stop the others. When both are needed, a session's lock first.
        self._lock = threading.RLock()
        self._sessions: dict[str, StressSession] = {}
        self._hosts = _load_hosts()
        self._current_key: str | None = None
        self._private_dir: Path | None = None  # askpass script and ssh sockets, mode 0700

    def hosts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(h) for h in self._hosts]

    def save_hosts(self, hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        clean = [h for h in map(_clean_host, hosts) if h]
        if not clean:
            clean = [dict(h) for h in DEFAULT_HOSTS]
        with self._lock:
            self._hosts = clean
            try:
                state_file.write_json(HOSTS_PATH, clean)
            except OSError as exc:
                log.error(f"[stress] Cannot save {HOSTS_PATH}: {exc}")
            return [dict(h) for h in self._hosts]

    def _ssh_base(self, sess: StressSession, *, master: bool = False) -> list[str]:
        cmd = ["ssh"]
        if sess.control_path:
            cmd += ["-S", sess.control_path]
        if master:
            cmd += ["-MNf", "-o", "ControlPersist=180"]
        cmd += [
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=8",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-p", str(sess.port),
        ]
        if sess.identity:
            cmd += ["-i", sess.identity, "-o", "IdentitiesOnly=yes"]
        if not sess.password:
            cmd += ["-o", "BatchMode=yes"]
        cmd += ["--", f"{sess.user}@{sess.host}"]
        return cmd

    def _dir(self) -> Path:
        with self._lock:
            if self._private_dir is None:
                self._private_dir = Path(tempfile.mkdtemp(prefix="po-stress-"))
            return self._private_dir

    def _ssh_env(self, sess: StressSession) -> dict[str, str]:
        env = os.environ.copy()
        if not sess.password:
            return env
        script = self._dir() / "askpass"
        if not script.exists():
            script.write_text("#!/bin/sh\nprintf '%s\\n' \"$PO_SSH_PASS\"\n", encoding="utf-8")
            script.chmod(0o700)
        env["SSH_ASKPASS"] = str(script)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["PO_SSH_PASS"] = sess.password
        env.setdefault("DISPLAY", ":0")
        return env

    def _ensure_master(self, sess: StressSession) -> None:
        if sess.local:
            return
        if not sess.control_path:
            # Short: a socket path has about 100 characters at most.
            sess.control_path = str(self._dir() / f"{hashlib.sha256(sess.key.encode()).hexdigest()[:16]}.sock")
        check = subprocess.run(
            ["ssh", "-O", "check", "-S", sess.control_path, "--", f"{sess.user}@{sess.host}"],
            capture_output=True,
            text=True,
        )
        if check.returncode == 0:
            return
        env = self._ssh_env(sess)
        proc = subprocess.run(
            self._ssh_base(sess, master=True),
            capture_output=True,
            text=True,
            env=env,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(_format_ssh_error(proc.stderr or proc.stdout or "", sess))

    def _close_master(self, sess: StressSession) -> None:
        if sess.local or not sess.control_path:
            return
        subprocess.run(
            ["ssh", "-O", "exit", "-S", sess.control_path, "--", f"{sess.user}@{sess.host}"],
            capture_output=True,
            text=True,
        )
        try:
            Path(sess.control_path).unlink(missing_ok=True)
        except OSError:
            pass

    def _run_ops(self, sess: StressSession, op: str, spec: dict[str, Any] | None = None) -> dict[str, Any]:
        if sess.local:
            with _LOCAL_LOCK:
                data = remote_ops.dispatch(op, spec or {})
            if data.get("error"):
                raise RuntimeError(str(data["error"]))
            return data
        self._ensure_master(sess)
        args = [op]
        if spec:
            args.append(base64.b64encode(json.dumps(spec).encode("utf-8")).decode("ascii"))
        env = self._ssh_env(sess)
        cmd = self._ssh_base(sess) + ["python3", "-"] + args
        proc = subprocess.run(
            cmd,
            input=OPS_SOURCE,
            capture_output=True,
            timeout=25,
            env=env,
        )
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        if not stdout.strip():
            raise RuntimeError(_format_ssh_error(stderr, sess) or f"SSH without output (code {proc.returncode})")
        try:
            data = json.loads(stdout.strip().splitlines()[-1])
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON from the target: {stdout[-400:]}") from exc
        if not isinstance(data, dict):
            raise RuntimeError("invalid answer from the target")
        if data.get("error"):
            raise RuntimeError(str(data["error"]))
        return data

    def _apply_probe(self, sess: StressSession, data: dict[str, Any]) -> None:
        sess.hostname = str(data.get("hostname") or sess.host)
        sess.nproc = int(data.get("nproc") or 0)
        sess.cpus = list(data.get("cpus") or [])
        sess.vms = list(data.get("vms") or [])
        sess.actors = list(data.get("actors") or [])
        sess.isolated = [int(x) for x in (data.get("isolated") or [])]
        sess.housekeeping = [int(x) for x in (data.get("housekeeping") or [])]
        sess.unassigned_isolated = [int(x) for x in (data.get("unassigned_isolated") or data.get("free_logical") or [])]
        sess.vm_cpus = [int(x) for x in (data.get("vm_cpus") or [])]
        sess.occupied = [int(x) for x in (data.get("occupied") or [])]
        sess.available = [int(x) for x in (data.get("available") or data.get("non_vm") or [])]
        sess.non_vm = list(sess.available)
        sess.cpu_source = str(data.get("cpu_source") or "")
        sess.free_logical_label = str(data.get("free_logical_label") or "")
        sess.stress_ng = data.get("stress_ng")
        sess.isolcpus = str(data.get("isolcpus") or "")
        sess.nohz_full = str(data.get("nohz_full") or "")
        sess.running = bool(data.get("running"))
        sess.stress = data.get("stress") if isinstance(data.get("stress"), dict) else None
        sess.last_error = str(data["error"]) if data.get("error") else None
        sess.connected = True
        sess.connected_at = sess.connected_at or time.time()
        self._ingest_counters(
            sess,
            sess.cpus,
            data.get("local_time") or time.time(),
            data.get("sys") if isinstance(data.get("sys"), dict) else None,
        )

    def _mean_load(self, sess: StressSession, ids: list[int]) -> float | None:
        if not ids:
            return None
        vals = []
        idset = set(ids)
        for cpu in sess.cpus:
            if int(cpu.get("id", -1)) in idset and cpu.get("load_pct") is not None:
                vals.append(float(cpu["load_pct"]))
        if not vals:
            return None
        return round(sum(vals) / len(vals), 1)

    def _rate_per_s(self, sess: StressSession, key: str, now_sys: dict[str, Any], dt: float) -> float | None:
        try:
            cur = float(now_sys[key])
            prev = float(sess.prev_sys[key])
        except (KeyError, TypeError, ValueError):
            return None
        if dt <= 0:
            return None
        return round(max(0.0, (cur - prev) / dt), 1)

    def _ingest_counters(
        self,
        sess: StressSession,
        rows: list[dict[str, Any]],
        ts: float,
        sys_snap: dict[str, Any] | None = None,
    ) -> None:
        now_counters: dict[int, tuple[int, int]] = {}
        for row in rows:
            try:
                cid = int(row.get("id"))
                idle = int(row.get("idle") or 0)
                total = int(row.get("total") or 0)
            except (TypeError, ValueError):
                continue
            now_counters[cid] = (idle, total)
        by_id = {int(c["id"]): c for c in sess.cpus if "id" in c}
        for cid, cur in now_counters.items():
            load = _pct(sess.prev_counters.get(cid), cur)
            if cid in by_id:
                by_id[cid]["load_pct"] = load
                by_id[cid]["idle"] = cur[0]
                by_id[cid]["total"] = cur[1]
            else:
                sess.cpus.append({"id": cid, "idle": cur[0], "total": cur[1], "load_pct": load})
        sess.prev_counters = now_counters
        stressed = [int(c) for c in ((sess.stress or {}).get("cpus") or [])]
        point: dict[str, Any] = {
            "t": ts,
            "stressed_pct": self._mean_load(sess, stressed),
            "vm_pct": self._mean_load(sess, sess.vm_cpus),
            "hk_pct": self._mean_load(sess, sess.housekeeping),
            "free_isol_pct": self._mean_load(sess, sess.unassigned_isolated),
        }
        now_sys = sys_snap or {}
        dt = (ts - sess.prev_sys_ts) if sess.prev_sys_ts else 0.0
        if now_sys:
            point["pgfault_s"] = self._rate_per_s(sess, "pgfault", now_sys, dt)
            point["pgmajfault_s"] = self._rate_per_s(sess, "pgmajfault", now_sys, dt)
            point["ctxt_s"] = self._rate_per_s(sess, "ctxt", now_sys, dt)
            point["pgpgin_s"] = self._rate_per_s(sess, "pgpgin", now_sys, dt)
            if now_sys.get("cache_miss_s") is not None:
                try:
                    point["cache_miss_s"] = round(float(now_sys["cache_miss_s"]), 1)
                except (TypeError, ValueError):
                    point["cache_miss_s"] = None
            if now_sys.get("cache_miss_pct") is not None:
                try:
                    point["cache_miss_pct"] = round(float(now_sys["cache_miss_pct"]), 1)
                except (TypeError, ValueError):
                    pass
            sess.cache_unavailable = bool(now_sys.get("cache_unavailable"))
            sess.prev_sys = {
                k: int(now_sys[k])
                for k in ("ctxt", "pgfault", "pgmajfault", "pgpgin", "pgpgout")
                if k in now_sys
            }
            sess.prev_sys_ts = ts
        if any(
            point.get(k) is not None
            for k in (
                "stressed_pct", "vm_pct", "hk_pct", "free_isol_pct",
                "pgfault_s", "ctxt_s", "cache_miss_s",
            )
        ):
            sess.history.append(point)
            if len(sess.history) > HISTORY_MAX:
                sess.history = sess.history[-HISTORY_MAX:]
        sess.last_stats_at = ts

    def _public_session(self, sess: StressSession) -> dict[str, Any]:
        elapsed = None
        if sess.running and sess.stress and sess.stress.get("started_at"):
            elapsed = round(time.time() - float(sess.stress["started_at"]), 1)
        return {
            "key": sess.key,
            "name": sess.name,
            "host": sess.host,
            "port": sess.port,
            "user": sess.user,
            "identity": sess.identity,
            "local": sess.local,
            "hostname": sess.hostname,
            "nproc": sess.nproc,
            "cpus": sess.cpus,
            "vms": sess.vms,
            "actors": sess.actors,
            "isolated": sess.isolated,
            "housekeeping": sess.housekeeping,
            "unassigned_isolated": sess.unassigned_isolated,
            "vm_cpus": sess.vm_cpus,
            "occupied": sess.occupied,
            "available": sess.available,
            "non_vm": sess.available,
            "cpu_source": sess.cpu_source,
            "free_logical_label": sess.free_logical_label,
            "stress_ng": sess.stress_ng,
            "isolcpus": sess.isolcpus,
            "nohz_full": sess.nohz_full,
            "running": sess.running,
            "stress": {**sess.stress, "elapsed_s": elapsed} if sess.stress else None,
            "history": sess.history[-90:],
            "log_tail": sess.log_tail,
            "error": sess.last_error,
            "connected": sess.connected,
            "connected_at": sess.connected_at,
            "last_stats_at": sess.last_stats_at,
            "cache_unavailable": sess.cache_unavailable,
        }

    def _summaries(self) -> list[dict[str, Any]]:
        out = []
        for sess in self._sessions.values():
            elapsed = None
            if sess.running and sess.stress and sess.stress.get("started_at"):
                elapsed = round(time.time() - float(sess.stress["started_at"]), 1)
            out.append({
                "key": sess.key,
                "name": sess.name,
                "host": sess.host,
                "hostname": sess.hostname,
                "local": sess.local,
                "connected": sess.connected,
                "running": sess.running,
                "cpus": (sess.stress or {}).get("cpus") if sess.stress else [],
                "elapsed_s": elapsed,
                "error": sess.last_error,
            })
        return out

    def _find(self, key: str | None) -> StressSession | None:
        with self._lock:
            k = key or self._current_key
            return self._sessions.get(k) if k else None

    def _answer(self, sess: StressSession | None, error: str | None = None) -> dict[str, Any]:
        with self._lock:
            answer = {
                "current": self._public_session(sess) if sess else None,
                "sessions": self._summaries(),
                "hosts": [dict(h) for h in self._hosts],
            }
        return {"error": error, **answer} if error else answer

    def _read_stats(self, sess: StressSession) -> None:
        data = self._run_ops(sess, "stats")
        sess.log_tail = str(data.get("log_tail") or "")
        sess.running = bool(data.get("running"))
        sess.stress = data.get("stress") if isinstance(data.get("stress"), dict) else None
        self._ingest_counters(
            sess,
            list(data.get("cpus") or []),
            data.get("local_time") or time.time(),
            data.get("sys") if isinstance(data.get("sys"), dict) else None,
        )

    def status(self, key: str | None = None) -> dict[str, Any]:
        sess = self._find(key)
        # A page polls every second or so: one that finds the node busy gets the last known state.
        if sess and sess.connected and sess.lock.acquire(blocking=False):
            try:
                if sess.connected:
                    self._read_stats(sess)
                    sess.last_error = None
            except Exception as exc:  # noqa: BLE001
                sess.last_error = str(exc)
            finally:
                sess.lock.release()
        return self._answer(sess)

    def connect(
        self,
        *,
        host: str,
        port: int = 22,
        user: str = "root",
        identity: str = "",
        password: str = "",
        name: str = "",
        force_ssh: bool = False,
    ) -> dict[str, Any]:
        """Open a session; ValueError when the target is not valid."""
        host = (host or "").strip()
        if not host:
            raise ValueError("Node address required")
        user = (user or "root").strip() or "root"
        port = check_target(host, port, user)
        key = session_key(user, host, port)
        local = not force_ssh and is_local_host(host)  # may ask the DNS
        with self._lock:
            sess = self._sessions.get(key)
            if sess is None:
                sess = StressSession(key=key, name=host, host=host, port=port, user=user, local=local)
                self._sessions[key] = sess
            self._current_key = key
        with sess.lock:
            sess.identity = (identity or "").strip() or sess.identity
            sess.password = password or sess.password
            sess.name = name.strip() or sess.name
            try:
                data = self._run_ops(sess, "probe")
            except Exception as exc:  # noqa: BLE001
                sess.connected = False
                sess.last_error = str(exc)
                self._close_master(sess)
                return self._answer(sess, str(exc))
            self._apply_probe(sess, data)
            try:
                time.sleep(0.3)
                self._read_stats(sess)
            except Exception as exc:  # noqa: BLE001 - the next poll tells
                log.warning(f"[stress] {key}: {exc}")
        return self._answer(sess)

    def _operate(self, key: str | None, op: str, spec: dict[str, Any] | None = None) -> dict[str, Any]:
        sess = self._find(key)
        if sess is None:
            return {"error": "No node connected"}
        with sess.lock:
            if not sess.connected:
                return {"error": "No node connected"}
            try:
                data = self._run_ops(sess, op, spec)
            except Exception as exc:  # noqa: BLE001
                sess.last_error = str(exc)
                return self._answer(sess, str(exc))
            sess.running = op == "start"
            sess.stress = data if op == "start" else None
            sess.last_error = None
        return self._answer(sess)

    def start(self, spec: dict[str, Any], key: str | None = None) -> dict[str, Any]:
        return self._operate(key, "start", spec)

    def stop(self, key: str | None = None) -> dict[str, Any]:
        return self._operate(key, "stop")

    def disconnect(self, key: str | None = None, *, stop_stress: bool = False) -> dict[str, Any]:
        with self._lock:
            k = key or self._current_key
            sess = self._sessions.pop(k, None) if k else None
            if self._current_key == k:
                self._current_key = next(iter(self._sessions), None)
        if sess:
            self._close(sess, stop_stress=stop_stress)
        return self._answer(self._find(None))

    def _close(self, sess: StressSession, *, stop_stress: bool) -> None:
        with sess.lock:
            if stop_stress and sess.connected:
                try:
                    self._run_ops(sess, "stop")
                except Exception as exc:  # noqa: BLE001
                    log.warning(f"[stress] {sess.key}: stress-ng not stopped: {exc}")
            sess.connected = False
            self._close_master(sess)

    def select(self, key: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(key)
            if not sess:
                return {"error": "unknown session"}
            self._current_key = key
        return self._answer(sess)

    def shutdown(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._current_key = None
        # Together: one that does not answer takes up to 25 s.
        threads = [threading.Thread(target=self._close, args=(s,), kwargs={"stop_stress": True}) for s in sessions]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if self._private_dir is not None:
            shutil.rmtree(self._private_dir, ignore_errors=True)
            self._private_dir = None


_MANAGER: StressManager | None = None
_MANAGER_LOCK = threading.Lock()


def get_stress_manager() -> StressManager:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = StressManager()
        return _MANAGER
