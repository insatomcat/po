# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""SV flows: their configuration, their sender processes and the standalone FastAPI service.

Each flow is one sender process that outlives this service. A pidfile lets the
next run find it again. The operations (:func:`create`, :func:`replace`,
:func:`delete`, :func:`delete_all`) are shared by the routes of this file and
by ``sv_api.py``, the same API inside the unified service.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import math
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from decimal import Decimal
from subprocess import Popen
from typing import Any, AsyncIterator, Dict, Optional
from urllib.parse import quote

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from open61850.ethernet import mac_to_bytes
from pydantic import BaseModel, Field

BASE_DIR = pathlib.Path(__file__).resolve().parent
if str(BASE_DIR.parent) not in sys.path:  # standalone run from this directory
    sys.path.append(str(BASE_DIR.parent))

import state_file  # noqa: E402

log = logging.getLogger(__name__)
_SEAPATH_RUN = shutil.which("seapath-run")
_SEAPATH_ALLOC_AVAILABLE = _SEAPATH_RUN is not None

CONFIG_PATH = BASE_DIR / "flows.json"
RECENTS_PATH = BASE_DIR / "recents.json"
RT_SENDER_PATH = BASE_DIR / "rt_sender"
# Sender of the SV flows: "open61850" (open61850-sv, default) or "rt_sender" (the C sender of this directory).
SV_SENDER = os.environ.get("PO_SV_SENDER", "open61850").strip().lower()
PIDS_DIR = BASE_DIR / "pids"
SMP_PER_SEC = 4800
# A sender that cannot start (no such interface, no privilege) ends within this time.
START_CHECK_S = 0.4
STOP_TIMEOUT_S = 5.0
LOG_MAX_BYTES = 1024 * 1024
LOG_KEPT_BYTES = 64 * 1024


class FlowError(Exception):
    """A refused operation, with its HTTP status."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class FlowConfig(BaseModel):
    """
    Saved configuration of an SV flow.
    """

    name: str = Field(..., description="Unique flow name")
    interface: str = Field(..., description="Network interface (e.g. eth0)")
    src_mac: str = Field(..., description="Source MAC address aa:bb:cc:dd:ee:ff")
    dst_mac: str = Field(..., description="Destination MAC address")
    svid: str = Field(..., description="svID (logical name of the stream)")
    appid: int = Field(..., ge=0, le=0xFFFF, description="SV APPID, required, 0-65535")
    conf_rev: int = Field(..., ge=0, le=0xFFFFFFFF, description="confRev, required, 0-4294967295")

    # Real-time parameters passed to the sender
    smp_synch: int = Field(
        0, ge=0, le=2, description="smpSynch (0=None, 1=Local, 2=Global) for --smp-synch"
    )
    vlan_id: Optional[int] = Field(
        None, ge=0, le=4095, description="VLAN ID 0-4095 for --vlan-id (None = no VLAN)"
    )
    vlan_priority: int = Field(
        0, ge=0, le=7, description="VLAN priority 0-7 for --vlan-priority"
    )
    freq_hz: float = Field(50.0, description="Frequency in Hz for --freq")
    i_peak: float = Field(10.0, description="Peak current in A for --i-peak")
    v_peak: float = Field(100.0, description="Peak voltage in V for --v-peak")
    phase_deg: float = Field(0.0, description="I/V phase shift in degrees for --phase")

    fault: bool = Field(
        False,
        description="Enable the fault mode (--fault); the other parameters are optional",
    )
    fault_i_peak: Optional[float] = Field(
        None, description="Peak fault current for --fault-i-peak"
    )
    fault_v_peak: Optional[float] = Field(
        None, description="Peak fault voltage for --fault-v-peak"
    )
    fault_phase_deg: Optional[float] = Field(
        None, description="Fault phase in degrees for --fault-phase"
    )
    fault_cycle_s: int = Field(
        2,
        ge=1,
        description="Period between fault starts (whole seconds) for --fault-cycle",
    )
    fault_smpcnt: int = Field(
        0,
        ge=0,
        le=SMP_PER_SEC - 1,
        description="smpCnt of the first fault sample (0 = on the second)",
    )
    fault_offset_s: int = Field(
        0,
        ge=0,
        description="Offset in seconds of the fault start within the cycle (0 = same second as the other flows with the same cycle)",
    )

    # Real-time CPU allocation (seapath-alloc, or taskset/chrt as fallback)
    seapath_isolation: str = Field(
        "exclusive_logical",
        description="Isolation mode of seapath-alloc: exclusive_logical, exclusive_physical, shared",
    )
    seapath_scheduler: str = Field(
        "FIFO", description="RT scheduler for seapath-alloc and chrt: FIFO, RR, OTHER"
    )
    seapath_priority: int = Field(
        80, ge=0, le=99, description="RT priority 0-99 (0 for OTHER, 1-99 for FIFO/RR)"
    )
    seapath_cpu_cores: Optional[str] = Field(
        None,
        description="CPU cores for the taskset fallback (e.g. '7' or '6,7'); ignored when seapath-alloc is available",
    )


class FlowState(FlowConfig):
    """
    Current state exposed by the API.
    """

    running: bool
    last_error: Optional[str] = None  # why a flow that should run does not


def _dump(model: BaseModel) -> dict:
    """The fields of a model, with pydantic 2 as with pydantic 1."""
    return model.model_dump() if hasattr(model, "model_dump") else model.dict()


_ISOLATIONS = ("exclusive_logical", "exclusive_physical", "shared")
_SCHEDULERS = {"FIFO": "-f", "RR": "-r", "OTHER": "-o"}  # chrt option
_CPU_LIST_RE = re.compile(r"\d+(-\d+)?(,\d+(-\d+)?)*")


def check_flow(cfg: FlowConfig) -> None:
    """ValueError when the sender could not run this configuration, with the field to correct."""
    if not cfg.name.strip() or not cfg.name.isprintable():
        raise ValueError("name must not be empty, nor have control characters")
    if cfg.name == "recents":
        raise ValueError("name: 'recents' is reserved (/flows/recents)")
    # A leading dash would be read as an option by the sender.
    if not re.fullmatch(r"[^\s/-][^\s/]{0,14}", cfg.interface):
        raise ValueError(f"interface: not an interface name: {cfg.interface!r}")
    if not re.fullmatch(r"[!-,.-~][ -~]{0,126}", cfg.svid):
        raise ValueError("svid must be 1 to 127 ASCII characters, the first one neither a dash nor a space")
    for field in ("src_mac", "dst_mac"):
        try:
            mac_to_bytes(getattr(cfg, field))
        except ValueError:
            raise ValueError(f"{field}: not a MAC address: {getattr(cfg, field)!r}") from None
    for field in ("freq_hz", "i_peak", "v_peak", "phase_deg", "fault_i_peak", "fault_v_peak", "fault_phase_deg"):
        value = getattr(cfg, field)
        if value is not None and not math.isfinite(value):
            raise ValueError(f"{field} must be a finite number")
    if cfg.seapath_isolation not in _ISOLATIONS:
        raise ValueError(f"seapath_isolation must be one of {', '.join(_ISOLATIONS)}")
    if cfg.seapath_scheduler not in _SCHEDULERS:
        raise ValueError(f"seapath_scheduler must be one of {', '.join(_SCHEDULERS)}")
    if cfg.seapath_scheduler != "OTHER" and cfg.seapath_priority == 0:
        raise ValueError("seapath_priority must be 1 to 99 with FIFO and RR")
    if cfg.seapath_cpu_cores and not _CPU_LIST_RE.fullmatch(cfg.seapath_cpu_cores):
        raise ValueError(f"seapath_cpu_cores: a list such as 4 or 4,6-7 is expected, got {cfg.seapath_cpu_cores!r}")


class FlowRuntime:
    """A flow and its sender process, which this run of the service started or found alive."""

    def __init__(
        self,
        config: FlowConfig,
        proc: Optional[Popen] = None,
        pid: Optional[int] = None,
        *,
        identity: Optional[str] = None,
        cores: Optional[str] = None,
        log_start: int = 0,
        error: Optional[str] = None,
    ) -> None:
        self.config = config
        self.proc = proc  # None when adopted
        self.pid = pid if proc is None else proc.pid
        self.identity = identity  # of an adopted process, see _process_identity
        self.cores = cores  # given by the taskset fallback
        self.log_start = log_start  # size of the log file before this sender
        self.error = error

    @property
    def running(self) -> bool:
        if self.proc is not None:
            return self.proc.poll() is None
        return self.pid is not None and self.identity is not None and _process_identity(self.pid) == self.identity


def to_flow_state(fr: FlowRuntime) -> FlowState:
    running = fr.running
    if not running and fr.error is None:
        fr.error = _exit_reason(fr)
    return FlowState(**_dump(fr.config), running=running, last_error=None if running else fr.error)


def migrate_flow_dict(item: dict) -> dict:
    """The old fault_cycle_s was a half period; the newer fields mark the current format."""
    raw = dict(item)
    new_format = "fault_smpcnt" in raw or "fault_offset_s" in raw
    if not new_format and "fault_cycle_s" in raw:
        try:
            old_half = float(raw["fault_cycle_s"])
            raw["fault_cycle_s"] = max(1, int(round(old_half * 2.0)))
        except (TypeError, ValueError):
            raw["fault_cycle_s"] = 2
    raw.setdefault("fault_smpcnt", 0)
    raw.setdefault("fault_offset_s", 0)
    try:
        raw["fault_cycle_s"] = max(1, int(round(float(raw.get("fault_cycle_s", 2)))))
    except (TypeError, ValueError):
        raw["fault_cycle_s"] = 2
    try:
        raw["fault_smpcnt"] = max(0, min(SMP_PER_SEC - 1, int(raw.get("fault_smpcnt", 0))))
    except (TypeError, ValueError):
        raw["fault_smpcnt"] = 0
    try:
        raw["fault_offset_s"] = max(0, int(raw.get("fault_offset_s", 0)))
    except (TypeError, ValueError):
        raw["fault_offset_s"] = 0
    return raw


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_flows()
    yield
    # The SV flows go on: they outlive the service (start_new_session) until the user stops them.


app = FastAPI(title="SV Generator Service", lifespan=_lifespan)
api = APIRouter(prefix="/api")

# One change of the flows at a time: starting or stopping a sender takes seconds.
_change_lock = threading.Lock()
# Held only to read or write the dict, so that the state can be read during a change.
flows_lock = threading.Lock()
flows: Dict[str, FlowRuntime] = {}

RECENTS_MAX = 10
recents: list[FlowConfig] = []
recents_lock = threading.Lock()


def list_flows_for_listener() -> list[dict]:
    """SV flows of the module loaded by the API (the dict behind /api/sv/flows)."""
    with flows_lock:
        return [
            {
                "name": fr.config.name,
                "svid": fr.config.svid,
                "fault": fr.config.fault,
                "fault_cycle_s": int(fr.config.fault_cycle_s),
                "fault_smpcnt": int(getattr(fr.config, "fault_smpcnt", 0)),
                "fault_offset_s": int(getattr(fr.config, "fault_offset_s", 0)),
            }
            for fr in flows.values()
        ]


def _add_to_recents(cfg: FlowConfig) -> None:
    """Add a flow to the recent ones (10 at most, unique by name), saved on disk."""
    with recents_lock:
        recents.insert(0, cfg)
        seen: set[str] = set()
        kept: list[FlowConfig] = []
        for c in recents:
            if c.name not in seen:
                seen.add(c.name)
                kept.append(c)
        recents.clear()
        recents.extend(kept[:RECENTS_MAX])
    _save_recents()


def _saved_items(path: pathlib.Path, key: str) -> list:
    data = state_file.read_json(path, {})
    items = data.get(key, []) if isinstance(data, dict) else None
    if not isinstance(items, list):
        log.warning(f"[sv] Unexpected format in {path}, ignored")
        state_file.keep_copy(path)
        return []
    return items


def _load_recents() -> None:
    """Load the recent flows from their file at startup."""
    loaded = []
    for item in _saved_items(RECENTS_PATH, "recents")[:RECENTS_MAX]:
        try:
            loaded.append(FlowConfig(**migrate_flow_dict(item)))
        except (TypeError, ValueError) as exc:
            log.warning(f"[sv] Recent flow skipped: {exc}")
    with recents_lock:
        recents[:] = loaded


def _save(path: pathlib.Path, payload: dict) -> None:
    try:
        state_file.write_json(path, payload, sort_keys=True)
    except (OSError, ValueError) as exc:
        log.error(f"[sv] Cannot save {path}: {exc}")


def _save_recents() -> None:
    with recents_lock:
        _save(RECENTS_PATH, {"recents": [_dump(c) for c in recents]})


def load_config() -> Dict[str, FlowConfig]:
    result: Dict[str, FlowConfig] = {}
    skipped = False
    for item in _saved_items(CONFIG_PATH, "flows"):
        try:
            cfg = FlowConfig(**migrate_flow_dict(item))
        except (TypeError, ValueError) as exc:
            name = item.get("name", "<unknown>") if isinstance(item, dict) else "<unknown>"
            log.warning(f"Skipping invalid SV flow config '{name}': {exc}")
            skipped = True
            continue
        result[cfg.name] = cfg
    if skipped:  # the next save erases them
        state_file.keep_copy(CONFIG_PATH)
    return result


def save_config() -> None:
    with flows_lock:
        payload = {"flows": [_dump(fr.config) for fr in flows.values()]}
    _save(CONFIG_PATH, payload)


def _number(value: float) -> str:
    """Decimal notation: argparse takes -1e-05 for an option."""
    return format(Decimal(repr(float(value))), "f")


def build_rt_sender_cmd(cfg: FlowConfig) -> list[str]:
    """The sender command of a flow: open61850-sv by default, rt_sender with PO_SV_SENDER=rt_sender.

    Both take the same options and produce the same samples (open61850 keeps
    the phase continuous across seconds at non-integer frequencies).
    """
    if SV_SENDER == "rt_sender":
        if not RT_SENDER_PATH.exists():
            raise RuntimeError(f"rt_sender binary not found at {RT_SENDER_PATH}")
        cmd: list[str] = [str(RT_SENDER_PATH)]
    else:
        cmd = [sys.executable, "-m", "open61850.sv_publisher"]

    cmd += ["--appid", str(cfg.appid)]
    cmd += ["--conf-rev", str(cfg.conf_rev)]
    cmd += ["--smp-synch", str(cfg.smp_synch)]

    if cfg.vlan_id is not None:
        cmd += ["--vlan-id", str(cfg.vlan_id)]
        cmd += ["--vlan-priority", str(cfg.vlan_priority)]

    cmd += ["--freq", _number(cfg.freq_hz)]
    cmd += ["--i-peak", _number(cfg.i_peak)]
    cmd += ["--v-peak", _number(cfg.v_peak)]
    cmd += ["--phase", _number(cfg.phase_deg)]

    if cfg.fault:
        cmd.append("--fault")
        if cfg.fault_i_peak is not None:
            cmd += ["--fault-i-peak", _number(cfg.fault_i_peak)]
        if cfg.fault_v_peak is not None:
            cmd += ["--fault-v-peak", _number(cfg.fault_v_peak)]
        if cfg.fault_phase_deg is not None:
            cmd += ["--fault-phase", _number(cfg.fault_phase_deg)]
        cmd += ["--fault-cycle", str(int(cfg.fault_cycle_s))]
        cmd += ["--fault-smpcnt", str(int(cfg.fault_smpcnt))]
        cmd += ["--fault-offset", str(int(cfg.fault_offset_s))]

    # Positional arguments: interface, MACs, svID
    cmd += [
        cfg.interface,
        cfg.src_mac,
        cfg.dst_mac,
        cfg.svid,
    ]

    return cmd


def _file_name(name: str) -> str:
    """A file name of its own for each flow name ("a b" and "a_b" differ), without a slash."""
    safe = quote(name, safe="")
    if len(safe) > 150:
        safe = f"{safe[:100]}-{hashlib.sha256(name.encode()).hexdigest()[:16]}"
    return safe


def _pidfile_path(name: str) -> pathlib.Path:
    return PIDS_DIR / f"{_file_name(name)}.pid"


def _old_pidfile_path(name: str) -> pathlib.Path:
    """Where earlier versions kept the PID (a bare number, the same file for "a b" and "a_b")."""
    return PIDS_DIR / f"{''.join(c if c.isalnum() or c in '-_' else '_' for c in name)}.pid"


def _log_path(name: str) -> pathlib.Path:
    return PIDS_DIR / f"{_file_name(name)}.log"


def _process_identity(pid: int) -> Optional[str]:
    """What tells a live process from a later one with the same PID: when it started. None once it has ended."""
    try:
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
        boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        if sys.platform.startswith("linux"):
            return None
    else:
        fields = stat.rpartition(")")[2].split()  # from the third one, the state
        return None if fields[0] in "ZX" else f"{boot}:{fields[19]}"
    ps = subprocess.run(["ps", "-o", "stat=,lstart=", "-p", str(pid)], capture_output=True, text=True, check=False)
    state, _, started = ps.stdout.strip().partition(" ")
    return started.strip() if state and not state.startswith("Z") else None


def _command_line(pid: int) -> str:
    try:
        return pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        if sys.platform.startswith("linux"):
            return ""
    ps = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, check=False)
    return ps.stdout


def _is_sender_of(pid: int, cfg: FlowConfig) -> bool:
    """Whether the process has the command line of this flow's sender (for pidfiles that hold only a number)."""
    command = _command_line(pid).strip()
    target = f"{cfg.interface} {cfg.src_mac} {cfg.dst_mac} {cfg.svid}"
    return command.endswith(target) and ("open61850.sv_publisher" in command or "rt_sender" in command)


def _write_pidfile(name: str, pid: int, identity: Optional[str]) -> None:
    PIDS_DIR.mkdir(parents=True, exist_ok=True)
    _pidfile_path(name).write_text(json.dumps({"pid": pid, "identity": identity}), encoding="utf-8")


def _remove_pidfile(name: str) -> None:
    with contextlib.suppress(OSError):
        _pidfile_path(name).unlink()


def _try_adopt_flow(cfg: FlowConfig) -> Optional[FlowRuntime]:
    """Adopt a flow whose sender process is still alive (it survives service restarts).

    The PID alone proves nothing: after a reboot it belongs to another process.
    """
    for path in dict.fromkeys((_pidfile_path(cfg.name), _old_pidfile_path(cfg.name))):
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            pid, saved_identity = (saved["pid"], saved["identity"]) if isinstance(saved, dict) else (int(saved), None)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        identity = _process_identity(pid)
        if identity is None or (identity != saved_identity if saved_identity else not _is_sender_of(pid, cfg)):
            continue
        if path != _pidfile_path(cfg.name):
            path.unlink(missing_ok=True)
        _write_pidfile(cfg.name, pid, identity)
        log.info(f"[sv] flow {cfg.name}: sender {pid} is still running")
        return FlowRuntime(cfg, pid=pid, identity=identity)
    return None


def _parse_cpu_list(s: str) -> set[int]:
    result: set[int] = set()
    for part in s.strip().split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            result.update(range(int(a), int(b) + 1))
        else:
            result.add(int(part))
    return result


def _find_free_isolated_cpu(reserved: "set[int]" = frozenset()) -> Optional[int]:  # type: ignore[assignment]
    """First isolated CPU no user process is pinned to, or None.

    ``reserved``: those already given to senders, which may not be pinned yet.
    """
    try:
        isolated = _parse_cpu_list(
            pathlib.Path('/sys/devices/system/cpu/isolated').read_text()
        )
        online = _parse_cpu_list(
            pathlib.Path('/sys/devices/system/cpu/online').read_text()
        )
    except OSError:
        return None

    if not isolated:
        return None

    busy: set[int] = set(reserved)
    for pid_dir in pathlib.Path('/proc').iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            if not (pid_dir / 'cmdline').read_bytes():  # kernel thread: empty cmdline
                continue
            status = (pid_dir / 'status').read_text()
        except OSError:
            continue
        for line in status.splitlines():
            if line.startswith('Cpus_allowed_list:'):
                allowed = _parse_cpu_list(line.split(':', 1)[1])
                if allowed < online:  # strict subset: the process is pinned
                    busy |= allowed & isolated
                break

    for cpu in sorted(isolated):
        if cpu not in busy:
            return cpu
    return None


def _open_log(name: str) -> Any:
    """The log file of a flow, opened for its sender, with only the end of a long one."""
    PIDS_DIR.mkdir(parents=True, exist_ok=True)
    path = _log_path(name)
    if path.exists() and path.stat().st_size > LOG_MAX_BYTES:
        with path.open("rb") as f:
            f.seek(-LOG_KEPT_BYTES, os.SEEK_END)
            end = f.read()
        path.write_bytes(end.partition(b"\n")[2])
    return path.open("ab")


def _exit_reason(fr: FlowRuntime) -> str:
    """Why the sender ended: its exit code and the last line it wrote."""
    code = fr.proc.returncode if fr.proc is not None else None
    try:
        with _log_path(fr.config.name).open("rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(max(fr.log_start, size - 4096))
            lines = f.read().decode("utf-8", "replace").split("\n")
    except OSError:
        lines = []
    last = next((line.strip() for line in reversed(lines) if line.strip()), "")
    return "the sender stopped" + (f" (exit code {code})" if code is not None else "") + (f": {last}" if last else "")


def _reserved_cpus(but: str) -> "set[int]":
    with flows_lock:
        others = [fr for name, fr in flows.items() if name != but and fr.cores]
    return set().union(*(_parse_cpu_list(fr.cores or "") for fr in others if fr.running))


def start_flow_process(cfg: FlowConfig, *, check: bool = False) -> FlowRuntime:
    """Start the sender of a flow; with ``check``, RuntimeError when it ends at once."""
    cmd = build_rt_sender_cmd(cfg)
    # SCHED_OTHER has no priority but 0; saved flows may have none for the others.
    priority = 0 if cfg.seapath_scheduler == "OTHER" else max(1, cfg.seapath_priority)
    cores: Optional[str] = None
    if _SEAPATH_ALLOC_AVAILABLE:
        cmd = [_SEAPATH_RUN, f"sv-sender-{cfg.name}", cfg.seapath_isolation,
               cfg.seapath_scheduler, str(priority), "--"] + cmd
    else:
        cores = cfg.seapath_cpu_cores or None
        if cores is None:
            cpu = _find_free_isolated_cpu(_reserved_cpus(cfg.name))
            if cpu is not None:
                cores = str(cpu)
        if cores is not None:
            cmd = ["taskset", "-c", cores, "chrt", _SCHEDULERS.get(cfg.seapath_scheduler, "-f"), str(priority)] + cmd
    log.info(f"[sv] start: {' '.join(cmd)}")
    # start_new_session=True: the process survives a restart of the po service.
    with _open_log(cfg.name) as out:
        log_start = out.tell()
        proc = Popen(
            cmd,
            stdout=out,
            stderr=out,
            start_new_session=True,
        )
    fr = FlowRuntime(cfg, proc=proc, cores=cores, log_start=log_start)
    _write_pidfile(cfg.name, proc.pid, _process_identity(proc.pid))
    if check:
        try:
            proc.wait(START_CHECK_S)
        except subprocess.TimeoutExpired:
            return fr
        _remove_pidfile(cfg.name)
        raise RuntimeError(_exit_reason(fr))
    return fr


def _wait_end(fr: FlowRuntime, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while fr.running:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def stop_flow_process(fr: FlowRuntime) -> None:
    """End the sender: SIGTERM, then SIGKILL after 5 s. RuntimeError when it is still there."""
    if fr.running and fr.pid is not None:
        try:
            os.kill(fr.pid, signal.SIGTERM)
            if not _wait_end(fr, STOP_TIMEOUT_S):
                log.warning(f"[sv] flow {fr.config.name}: sender {fr.pid} ignores SIGTERM, killed")
                os.killpg(fr.pid, signal.SIGKILL)  # it leads its own session
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            raise RuntimeError(f"cannot stop sender {fr.pid}: {exc.strerror}") from exc
        if not _wait_end(fr, 2.0):
            raise RuntimeError(f"sender {fr.pid} does not stop")
    _remove_pidfile(fr.config.name)


def init_flows() -> None:
    """Load the saved flows and start them (once, at startup)."""
    _load_recents()
    rebuild_from_config()


def rebuild_from_config() -> None:
    """Load flows.json. Adopt the processes still alive (PID) or start new ones.
    SV flows survive a restart of the po service (start_new_session)."""
    cfgs = load_config()
    with _change_lock:
        with flows_lock:
            flows.clear()
        for name, cfg in cfgs.items():
            fr = _try_adopt_flow(cfg)
            if fr is None:
                try:
                    fr = start_flow_process(cfg)
                except Exception as exc:
                    log.warning(f"Failed to start flow {name}: {exc}")
                    fr = FlowRuntime(cfg, error=str(exc))
            with flows_lock:
                flows[name] = fr


# --- operations of the API -------------------------------------------------


def _checked(data: Dict[str, Any]) -> FlowConfig:
    try:
        cfg = FlowConfig(**data)
        check_flow(cfg)
    except (TypeError, ValueError) as exc:  # pydantic.ValidationError is a ValueError
        raise FlowError(422, str(exc)) from None
    return cfg


def _start(cfg: FlowConfig) -> FlowRuntime:
    try:
        return start_flow_process(cfg, check=True)
    except Exception as exc:
        log.warning(f"[sv] flow {cfg.name}: start failed: {exc}")
        raise FlowError(500, str(exc)) from exc


def _stop(fr: FlowRuntime) -> None:
    try:
        stop_flow_process(fr)
    except RuntimeError as exc:
        log.error(f"[sv] flow {fr.config.name}: {exc}")
        raise FlowError(500, str(exc)) from exc


def _get(name: str) -> FlowRuntime:
    with flows_lock:
        fr = flows.get(name)
    if fr is None:
        raise FlowError(404, "Flow not found")
    return fr


def _keep(fr: FlowRuntime) -> dict:
    with flows_lock:
        flows[fr.config.name] = fr
    _add_to_recents(fr.config)
    save_config()
    return _dump(to_flow_state(fr))


def list_states() -> "list[dict]":
    with flows_lock:
        current = list(flows.values())
    return [_dump(to_flow_state(fr)) for fr in current]


def list_recents() -> "list[dict]":
    """The last 10 (unique) flows, to restart them."""
    with recents_lock:
        return [_dump(c) for c in recents]


def get_state(name: str) -> dict:
    return _dump(to_flow_state(_get(name)))


def create(data: Dict[str, Any]) -> dict:
    """Start a new flow, or one whose sender has stopped."""
    cfg = _checked(data)
    with _change_lock:
        with flows_lock:
            current = flows.get(cfg.name)
        if current is not None and current.running:
            raise FlowError(409, "Flow already exists")
        return _keep(_start(cfg))


def replace(name: str, data: Dict[str, Any]) -> dict:
    """Restart a flow with another configuration; the previous one goes on when the new one cannot start."""
    cfg = _checked({**data, "name": name})
    with _change_lock:
        previous = _get(name)
        _stop(previous)
        try:
            return _keep(_start(cfg))
        except FlowError as exc:
            try:
                restarted = start_flow_process(previous.config)
            except Exception as again:
                restarted = FlowRuntime(previous.config, error=str(again))
            with flows_lock:
                flows[name] = restarted
            raise FlowError(exc.status, f"{exc.detail} (the previous configuration is kept)") from exc


def delete(name: str) -> None:
    with _change_lock:
        fr = _get(name)
        _stop(fr)
        _add_to_recents(fr.config)
        with flows_lock:
            del flows[name]
        save_config()


def delete_all() -> None:
    with _change_lock:
        with flows_lock:
            current = list(flows.values())
        failures = []
        for fr in current:
            try:
                _stop(fr)
            except FlowError as exc:
                failures.append(f"{fr.config.name}: {exc.detail}")
                continue
            _add_to_recents(fr.config)
            with flows_lock:
                del flows[fr.config.name]
        save_config()
        if failures:
            raise FlowError(500, "; ".join(failures))


def _webui_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SV Generator - Flows</title>
  <style>
    :root {
      --bg: #1a1b26;
      --surface: #24283b;
      --text: #c0caf5;
      --muted: #565f89;
      --accent: #7aa2f7;
      --danger: #f7768e;
      --success: #9ece6a;
    }
    * { box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 1.5rem;
      line-height: 1.5;
    }
    h1 { font-size: 1.5rem; font-weight: 600; margin: 0 0 1rem 0; color: var(--accent); }
    .toolbar { display: flex; gap: 0.75rem; align-items: center; margin-bottom: 1.25rem; flex-wrap: wrap; }
    .btn {
      padding: 0.5rem 0.75rem;
      border: none;
      border-radius: 6px;
      font-size: 0.875rem;
      cursor: pointer;
      background: var(--surface);
      color: var(--text);
    }
    .btn:hover { filter: brightness(1.15); }
    .btn--accent { background: var(--accent); color: var(--bg); }
    .btn--danger { background: var(--danger); color: #fff; }
    .btn--small { padding: 0.35rem 0.6rem; font-size: 0.8rem; }
    table {
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border-radius: 8px;
      overflow: hidden;
    }
    th, td { padding: 0.6rem 0.75rem; text-align: left; }
    th {
      background: rgba(0,0,0,0.2);
      font-weight: 600;
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--muted);
    }
    tr:hover td { background: rgba(255,255,255,0.03); }
    .status { font-weight: 500; }
    .status.running { color: var(--success); }
    .status.stopped { color: var(--danger); }
    .details-row td {
      background: #0f0f14;
      padding: 1rem 0.75rem;
      border-top: none;
      vertical-align: top;
    }
    .details-grid {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 0.25rem 1rem;
      font-size: 0.85rem;
    }
    .details-grid dt { color: var(--muted); margin: 0; }
    .details-grid dd { margin: 0; }
    .recents-section { margin-top: 2rem; border-top: 1px solid var(--surface); }
    .recents-section h2 {
      font-size: 1rem;
      font-weight: 600;
      margin: 0.75rem 0 0.5rem 0;
      color: var(--muted);
    }
    .empty { text-align: center; padding: 2rem; color: var(--muted); }
    #msg { font-size: 0.85rem; margin-top: 0.5rem; }
    #msg.err { color: var(--danger); }
    #msg.ok { color: var(--success); }
  </style>
</head>
<body>
  <h1>SV Generator</h1>
  <div class="toolbar">
    <button type="button" id="refresh" class="btn">Refresh</button>
    <button type="button" id="deleteAll" class="btn btn--danger">Delete all</button>
  </div>
  <div id="msg"></div>
  <h2 style="font-size:1rem; font-weight:600; margin:1.5rem 0 0.5rem 0; color:var(--muted);">Flows</h2>
  <table>
    <thead>
      <tr>
        <th></th>
        <th>Name</th>
        <th>Interface</th>
        <th>src_mac → dst_mac</th>
        <th>svID</th>
        <th>VLAN</th>
        <th></th>
      </tr>
    </thead>
    <tbody id="tbody"></tbody>
  </table>
  <div class="recents-section">
  <h2>Recent</h2>
  <table>
    <thead>
      <tr>
        <th></th>
        <th>Name</th>
        <th>Interface</th>
        <th>src_mac → dst_mac</th>
        <th>svID</th>
        <th>VLAN</th>
        <th></th>
      </tr>
    </thead>
    <tbody id="recents-tbody"></tbody>
  </table>
  </div>
  <script>
    const tbody = document.getElementById('tbody');
    const recentsTbody = document.getElementById('recents-tbody');
    const msg = document.getElementById('msg');
    function setMsg(text, isErr) {
      msg.textContent = text;
      msg.className = isErr ? 'err' : 'ok';
    }
    function formatFlowDetails(f) {
      const kv = [
        ['name', f.name],
        ['interface', f.interface],
        ['src_mac', f.src_mac],
        ['dst_mac', f.dst_mac],
        ['svid', f.svid],
        ['appid', f.appid],
        ['conf_rev', f.conf_rev],
        ['smp_synch', f.smp_synch],
        ['vlan_id', f.vlan_id],
        ['vlan_priority', f.vlan_priority],
        ['freq_hz', f.freq_hz],
        ['i_peak', f.i_peak],
        ['v_peak', f.v_peak],
        ['phase_deg', f.phase_deg],
        ['fault', f.fault],
        ['fault_i_peak', f.fault_i_peak],
        ['fault_v_peak', f.fault_v_peak],
        ['fault_phase_deg', f.fault_phase_deg],
        ['fault_cycle_s', f.fault_cycle_s],
        ['fault_smpcnt', f.fault_smpcnt],
        ['fault_offset_s', f.fault_offset_s],
        ['seapath_isolation', f.seapath_isolation],
        ['seapath_scheduler', f.seapath_scheduler],
        ['seapath_priority', f.seapath_priority],
        ['seapath_cpu_cores', f.seapath_cpu_cores],
      ];
      return kv.filter(([,v]) => v !== undefined && v !== null)
        .map(([k,v]) => '<dt>' + escapeHtml(k) + '</dt><dd>' + escapeHtml(String(v)) + '</dd>').join('');
    }
    async function load() {
      try {
        const r = await fetch('/api/flows');
        if (!r.ok) throw new Error(r.status + ' ' + r.statusText);
        const flows = await r.json();
        tbody.innerHTML = flows.length === 0
          ? '<tr><td colspan="7" class="empty">No flow.</td></tr>'
          : flows.flatMap(f => {
              const rowId = 'row-' + escapeHtml(f.name);
              const detailsId = 'details-' + escapeHtml(f.name);
              return [
                '<tr id="' + rowId + '">' +
                  '<td><button type="button" class="btn btn--small" data-target="' + detailsId + '" aria-label="Details">Details</button></td>' +
                  '<td>' + escapeHtml(f.name) + (f.running ? '' : ' <span class="status stopped">' + escapeHtml(f.last_error || 'stopped') + '</span>') + '</td>' +
                  '<td>' + escapeHtml(f.interface) + '</td>' +
                  '<td>' + escapeHtml(f.src_mac) + ' → ' + escapeHtml(f.dst_mac) + '</td>' +
                  '<td>' + escapeHtml(f.svid) + '</td>' +
                  '<td>' + (f.vlan_id != null ? f.vlan_id + (f.vlan_priority != null ? ' (prio ' + f.vlan_priority + ')' : '') : '–') + '</td>' +
                  '<td><button type="button" class="btn btn--danger btn--small delete-one" data-name="' + escapeHtml(f.name) + '">Delete</button></td>' +
                '</tr>',
                '<tr id="' + detailsId + '" class="details-row" style="display:none"><td colspan="7"><div class="details-grid">' + formatFlowDetails(f) + '</div></td></tr>'
              ];
            }).join('');
        tbody.querySelectorAll('[data-target]').forEach(btn => {
          btn.addEventListener('click', () => {
            const el = document.getElementById(btn.dataset.target);
            const visible = el.style.display !== 'none';
            el.style.display = visible ? 'none' : 'table-row';
            btn.textContent = visible ? 'Details' : 'Hide';
          });
        });
        tbody.querySelectorAll('.delete-one').forEach(btn => {
          btn.addEventListener('click', () => deleteFlow(btn.dataset.name));
        });
        loadRecents(flows);
      } catch (e) {
        setMsg('Error: ' + e.message, true);
      }
    }
    let lastRecents = [];
    async function loadRecents(currentFlows) {
      try {
        const r = await fetch('/api/flows/recents');
        if (!r.ok) return;
        const recents = await r.json();
        lastRecents = recents;
        const runningNames = new Set((currentFlows || []).filter(f => f.running).map(f => f.name));
        recentsTbody.innerHTML = recents.length === 0
          ? '<tr><td colspan="7" class="empty">No recent flow.</td></tr>'
          : recents.flatMap((cfg, i) => {
              const canRestart = !runningNames.has(cfg.name);
              const detailsId = 'recents-details-' + i;
              return [
                '<tr>' +
                  '<td><button type="button" class="btn btn--small" data-target="' + detailsId + '" aria-label="Details">Details</button></td>' +
                  '<td>' + escapeHtml(cfg.name) + '</td>' +
                  '<td>' + escapeHtml(cfg.interface) + '</td>' +
                  '<td>' + escapeHtml(cfg.src_mac) + ' → ' + escapeHtml(cfg.dst_mac) + '</td>' +
                  '<td>' + escapeHtml(cfg.svid) + '</td>' +
                  '<td>' + (cfg.vlan_id != null ? cfg.vlan_id + (cfg.vlan_priority != null ? ' (prio ' + cfg.vlan_priority + ')' : '') : '–') + '</td>' +
                  '<td>' + (canRestart
                    ? '<button type="button" class="btn btn--accent btn--small restart-one" data-idx="' + i + '">Restart</button>'
                    : '<span class="status running">Running</span>') + '</td>' +
                '</tr>',
                '<tr id="' + detailsId + '" class="details-row" style="display:none"><td colspan="7"><div class="details-grid">' + formatFlowDetails(cfg) + '</div></td></tr>'
              ];
            }).join('');
        recentsTbody.querySelectorAll('[data-target]').forEach(btn => {
          btn.addEventListener('click', () => {
            const el = document.getElementById(btn.dataset.target);
            const visible = el.style.display !== 'none';
            el.style.display = visible ? 'none' : 'table-row';
            btn.textContent = visible ? 'Details' : 'Hide';
          });
        });
        recentsTbody.querySelectorAll('.restart-one').forEach(btn => {
          btn.addEventListener('click', () => restartFlow(lastRecents[parseInt(btn.dataset.idx, 10)]));
        });
      } catch (e) {}
    }
    async function restartFlow(cfg) {
      try {
        const r = await fetch('/api/flows', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(cfg),
        });
        if (!r.ok) throw new Error(r.status + ' ' + (await r.text()));
        setMsg('Flow "' + cfg.name + '" restarted.', false);
        load();
      } catch (e) {
        setMsg('Error: ' + e.message, true);
      }
    }
    function escapeHtml(s) {
      if (s == null) return '';
      return String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
    }
    async function deleteFlow(name) {
      if (!confirm('Delete flow "' + name + '"?')) return;
      try {
        const r = await fetch('/api/flows/' + encodeURIComponent(name), { method: 'DELETE' });
        if (!r.ok) throw new Error(r.status + ' ' + r.statusText);
        setMsg('Flow "' + name + '" deleted.', false);
        load();
      } catch (e) {
        setMsg('Error: ' + e.message, true);
      }
    }
    async function deleteAll() {
      if (!confirm('Delete every flow?')) return;
      try {
        const r = await fetch('/api/flows', { method: 'DELETE' });
        if (!r.ok) throw new Error(r.status + ' ' + r.statusText);
        setMsg('Every flow was deleted.', false);
        load();
      } catch (e) {
        setMsg('Error: ' + e.message, true);
      }
    }
    document.getElementById('refresh').addEventListener('click', () => { setMsg('', false); load(); });
    document.getElementById('deleteAll').addEventListener('click', deleteAll);
    load();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def webui_index() -> HTMLResponse:
    """Web page: the flows and their delete buttons."""
    return HTMLResponse(content=_webui_html())


@contextlib.contextmanager
def _http_errors() -> Any:
    try:
        yield
    except FlowError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc


@api.get("/flows", response_model=list[FlowState])
def _list_flows() -> list[dict]:
    return list_states()


@api.post("/flows", response_model=FlowState, status_code=201)
def _create_flow(cfg: FlowConfig) -> dict:
    with _http_errors():
        return create(_dump(cfg))


@api.delete("/flows")
def _delete_all_flows() -> dict:
    with _http_errors():
        delete_all()
    return {"status": "ok"}


@api.get("/flows/recents")
def _list_recents() -> list[dict]:
    return list_recents()


# {name:path}: a name may have a slash, sent as %2F.
@api.get("/flows/{name:path}", response_model=FlowState)
def _get_flow(name: str) -> dict:
    with _http_errors():
        return get_state(name)


@api.put("/flows/{name:path}", response_model=FlowState)
def _update_flow(name: str, cfg: FlowConfig) -> dict:
    with _http_errors():
        return replace(name, _dump(cfg))


@api.delete("/flows/{name:path}")
def _delete_flow(name: str) -> dict:
    with _http_errors():
        delete(name)
    return {"status": "ok"}


app.include_router(api)

