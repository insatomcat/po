# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Long-running HTTP service that manages MMS report subscriptions.

The service starts once with its global settings (--victoriametrics-url,
--vm-batch-ms). Each subscription (one IED, optionally one logical device)
runs in its own thread: it connects, finds and enables the report control
blocks, and pushes every report to VictoriaMetrics. The HTTP API creates,
changes and deletes subscriptions and toggles their debug output (reports
as text in the log). State is kept in mms/subscriptions.json.

  POST   /subscriptions        {"id"?, "ied_host", "ied_port", "domain"?, "scl"?,
                                "rcb_filter"?, "rcb_list"?, "debug"?, "triggers"?,
                                "integrity_ms"?, "first_instance"?} -> 201 and
                                the subscription
  GET    /subscriptions        -> every subscription, with last_error and rcb_items
  GET    /subscriptions/<id>   -> one subscription, or 404
  PUT    /subscriptions/<id>   same fields as POST, all optional; a debug-only
                               change applies at once, anything else restarts
                               the subscription thread
  DELETE /subscriptions/<id>   stop and delete one subscription -> 204
  DELETE /subscriptions        stop and delete all of them -> 204
  GET    /healthz              200
  GET    /logs                 the service log as server-sent events

The routes are those of mms_api.handle_mms, saved commands included.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Bootstrap for a standalone run (python3 mms/mms_service.py)
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import argparse
import logging
import queue
import signal
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Dict, Optional

from open61850 import scl
from open61850.mms import (
    OBJECT_CLASS_DOMAIN,
    OBJECT_CLASS_NAMED_VARIABLE,
    MmsClient,
    MmsError,
    ObjectName,
    control,
    decode_report,
    is_report,
    rcb,
)
from open61850.mms import pdu as pdu_types

import http_json
import po_logging
import state_file
from mms import reporting
from mms.scl_parser import parse_scl_data_set_members_with_components
from mms.victoriametrics_push import flush_all, push_lines

log = logging.getLogger(__name__)


@dataclass
class SubscriptionConfig:
    id: str
    ied_host: str
    ied_port: int
    domain: str = ""  # one logical device; empty: every one the IED has
    scl: Optional[str] = None  # CID/SCD: block names without asking the IED, and a consistency check
    rcb_list: Optional[str] = None  # older: file of block names
    debug: bool = False
    triggers: Optional[str] = None  # e.g. "integrity,gi" (default) or "dchg,qchg,integrity,gi"
    integrity_ms: int = 2000
    rcb_filter: Optional[str] = None  # e.g. "CB_LDPX_*, CB_LDADD_*"; empty: every block
    first_instance: int = 1  # lowest RCB instance po may take; lower ones stay free for other clients


CONFIG_FIELDS = ("ied_host", "ied_port", "domain", "scl", "rcb_list", "rcb_filter", "debug", "triggers", "integrity_ms",
                 "first_instance")


def _text(data: Dict[str, Any], name: str, *, required: bool = False) -> str:
    value = data.get(name)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{name}: a string is expected, got {value!r}")
    if required and not value.strip():
        raise ValueError(f"{name} must not be empty")
    return value.strip()


def _whole(data: Dict[str, Any], name: str, default: int, low: int, high: int) -> int:
    value = data.get(name)
    if value is None:
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"invalid {name}") from None
    if not low <= number <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return number


def config_from_json(data: Dict[str, Any], sub_id: Optional[str] = None) -> SubscriptionConfig:
    """A subscription from an API body; raises KeyError (missing ied_host) or ValueError."""
    data["ied_host"]
    debug = data.get("debug")
    if debug is not None and not isinstance(debug, bool):
        raise ValueError(f"debug: true or false is expected, got {debug!r}")
    cfg = SubscriptionConfig(
        id=str(sub_id or data.get("id") or uuid.uuid4().hex),
        ied_host=_text(data, "ied_host", required=True),
        ied_port=_whole(data, "ied_port", 102, 1, 65535),
        domain=_text(data, "domain"),
        scl=_text(data, "scl") or None,
        rcb_list=_text(data, "rcb_list") or None,
        rcb_filter=_text(data, "rcb_filter") or None,
        debug=bool(debug),
        triggers=_text(data, "triggers") or None,
        integrity_ms=_whole(data, "integrity_ms", 2000, 0, 0xFFFFFFFF),  # 0: no integrity report
        first_instance=_whole(data, "first_instance", 1, 1, 99),
    )
    reporting.parse_triggers(cfg.triggers)
    return cfg


def config_to_json(cfg: SubscriptionConfig) -> Dict[str, Any]:
    out = {"id": cfg.id, **{name: getattr(cfg, name) for name in CONFIG_FIELDS}}
    out["triggers"] = cfg.triggers or reporting.DEFAULT_TRIGGERS
    return out


@dataclass
class _Worker:
    """One run of a subscription: its configuration, its thread and its connection.

    A change starts a new worker. The stop event belongs to the worker: one still
    connecting when it is stopped ends by itself later, without touching its successor.
    """

    cfg: SubscriptionConfig
    stop: threading.Event = field(default_factory=threading.Event)
    thread: Optional[threading.Thread] = None
    client: Optional[MmsClient] = None


@dataclass
class _Session:
    """What one connection is subscribed to, and the blocks it still waits for."""

    settings: "rcb.RcbSettings"
    scl_labels: Dict[str, list]
    pending: "list[list[ObjectName]]"  # per block, its candidate instances
    selection_error: Optional[str] = None  # no block to subscribe to
    enabled: "list[ObjectName]" = field(default_factory=list)
    data_sets: "Dict[str, reporting.DataSetInfo]" = field(default_factory=dict)
    logged: "set[str]" = field(default_factory=set)  # errors already in the log


@dataclass
class SubscriptionRuntime:
    config: SubscriptionConfig
    last_error: Optional[str] = None
    connected: bool = False
    worker: Optional[_Worker] = None
    lifecycle: threading.Lock = field(default_factory=threading.Lock)  # held while a worker is replaced
    total_reports: int = 0
    reports_since_log: int = 0
    last_log_ts: float = 0.0
    rcb_items: list = field(default_factory=list)  # subscribed RCBs (filled by the worker)


@dataclass
class MMSCommandConfig:
    """Saved configuration of an MMS command (write/operate)."""

    id: str
    name: str
    ied_host: str
    ied_port: int
    domain: str
    item: str
    position: str  # "open" | "closed"


# ctlVal of a double point control (DPC): TRUE closes, FALSE opens.
COMMAND_POSITIONS = {"open": False, "closed": True}
# po is a substation control tool: station-control, like IEDscout.
COMMAND_ORIGIN = control.Origin(control.OR_CAT_STATION_CONTROL, b"po")


RECENTS_MAX = 20
_RECONNECT_DELAY_INITIAL = 5.0
_RECONNECT_DELAY_MAX = 60.0
# A block whose every instance is in use is tried again at this interval, on the same connection.
_RETRY_BLOCKS_S = 30.0

# State files (in mms/)
_MMS_DIR = Path(__file__).resolve().parent
SUBSCRIPTIONS_PATH = _MMS_DIR / "subscriptions.json"
RECENTS_PATH = _MMS_DIR / "recents.json"
COMMANDS_PATH = _MMS_DIR / "commands.json"


class SubscriptionManager:
    """Holds every subscription (in memory, saved on disk)."""

    def __init__(self, vm_url: Optional[str], vm_batch_ms: int) -> None:
        self._subs: Dict[str, SubscriptionRuntime] = {}
        self._recents: list[Dict[str, Any]] = []
        self._commands: Dict[str, MMSCommandConfig] = {}
        self._ctl_nums: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._vm_url = vm_url
        self._vm_batch_ms = vm_batch_ms
        self._state_path = SUBSCRIPTIONS_PATH
        self._recents_path = RECENTS_PATH
        self._commands_path = COMMANDS_PATH
        self._load_state()
        self._load_recents()
        self._load_commands()

    def list_subscriptions(self) -> Dict[str, SubscriptionRuntime]:
        with self._lock:
            return dict(self._subs)

    def get_subscription(self, sub_id: str) -> Optional[SubscriptionRuntime]:
        with self._lock:
            return self._subs.get(sub_id)

    def create_subscription(self, cfg: SubscriptionConfig) -> SubscriptionRuntime:
        with self._lock:
            if cfg.id in self._subs:
                raise ValueError(f"subscription {cfg.id!r} already exists")
            runtime = SubscriptionRuntime(config=cfg)
            self._subs[cfg.id] = runtime
            self._save_state_locked()
        self._restart_worker(runtime)
        self._add_to_recents(runtime)
        return runtime

    def update_subscription(self, sub_id: str, new_fields: Dict[str, Any]) -> SubscriptionRuntime:
        """Change the given fields (None: leave it); KeyError when unknown, ValueError when invalid."""
        changes = {k: v for k, v in new_fields.items() if v is not None and k in CONFIG_FIELDS}
        with self._lock:
            runtime = self._subs.get(sub_id)
            if not runtime:
                raise KeyError(sub_id)
            cfg = config_from_json({**asdict(runtime.config), **changes}, sub_id)
            if set(changes) == {"debug"}:  # applies at once, no restart
                runtime.config.debug = cfg.debug
                self._save_state_locked()
                log.info(f"[MMS] Stream {sub_id}: debug={cfg.debug} (no restart)")
                return runtime
            runtime.config = cfg
            self._save_state_locked()
        self._restart_worker(runtime)
        return runtime

    def delete_subscription(self, sub_id: str) -> None:
        with self._lock:
            runtime = self._subs.pop(sub_id, None)
            self._save_state_locked()
        if runtime:
            self._add_to_recents(runtime)
            self._stop_worker(runtime)

    def purge_all(self) -> None:
        """Delete every subscription (stop all threads, reset the state file)."""
        with self._lock:
            runtimes = list(self._subs.values())
            self._subs.clear()
            self._save_state_locked()
        for rt in runtimes:
            self._add_to_recents(rt)
        self._stop_workers(runtimes)

    def stop_all(self) -> None:
        """Stop every stream (their RCBs are disabled and released) and keep the configuration.

        The reports still waiting for VictoriaMetrics are sent.
        """
        with self._lock:
            runtimes = list(self._subs.values())
        self._stop_workers(runtimes)
        flush_all()

    def get_recents(self) -> list[Dict[str, Any]]:
        with self._lock:
            return list(self._recents)

    def _add_to_recents(self, runtime: SubscriptionRuntime) -> None:
        """Add a subscription to the recent ones (last 20, unique by id)."""
        cfg = runtime.config
        entry = {**config_to_json(cfg), "triggers": cfg.triggers, "rcb_items": list(runtime.rcb_items)}
        with self._lock:
            self._recents = [e for e in self._recents if e.get("id") != cfg.id]
            self._recents.insert(0, entry)
            self._recents = self._recents[:RECENTS_MAX]
            self._save_recents_locked()

    def _load_recents(self) -> None:
        raw = state_file.read_json(self._recents_path, [])
        items = raw.get("recents", raw.get("recent", [])) if isinstance(raw, dict) else raw
        self._recents = [e for e in items or [] if isinstance(e, dict)][:RECENTS_MAX] if isinstance(items, list) else []

    def _save_recents_locked(self) -> None:
        try:
            state_file.write_json(self._recents_path, {"recents": self._recents})
        except (OSError, TypeError, ValueError) as e:
            log.error(f"[Recents] Cannot save {self._recents_path}: {e}")

    # --- MMS commands (saved, sent on request) ---

    def list_commands(self) -> list[Dict[str, Any]]:
        with self._lock:
            return [asdict(c) for c in self._commands.values()]

    def get_command(self, cmd_id: str) -> Optional[MMSCommandConfig]:
        with self._lock:
            return self._commands.get(cmd_id)

    def create_command(self, cfg: MMSCommandConfig) -> MMSCommandConfig:
        with self._lock:
            if cfg.id in self._commands:
                raise ValueError(f"command {cfg.id!r} already exists")
            self._commands[cfg.id] = cfg
            self._save_commands_locked()
        return cfg

    def delete_command(self, cmd_id: str) -> None:
        with self._lock:
            if cmd_id not in self._commands:
                raise KeyError(cmd_id)
            self._commands.pop(cmd_id, None)
            self._save_commands_locked()

    def purge_commands(self) -> None:
        with self._lock:
            self._commands.clear()
            self._save_commands_locked()

    def send_command(self, cmd_id: str) -> Dict[str, Any]:
        """Operate the configured control once; raise ControlError when the IED refuses it."""
        with self._lock:
            cfg = self._commands.get(cmd_id)
            if not cfg:
                raise KeyError(cmd_id)
            ctl_num = self._ctl_nums.get(cmd_id, 0)
            self._ctl_nums[cmd_id] = (ctl_num + 1) & 0xFF
        if cfg.position not in COMMAND_POSITIONS:
            raise ValueError(f"position must be one of: {'|'.join(COMMAND_POSITIONS)}")

        name = ObjectName(cfg.item, cfg.domain)
        log.info(f"[MMS-CMD] {cfg.position} {name} on {cfg.ied_host}:{cfg.ied_port} ctlNum={ctl_num}")
        try:
            with MmsClient.connect(cfg.ied_host, cfg.ied_port, timeout=5.0) as client:
                result = control.operate(
                    client, name, COMMAND_POSITIONS[cfg.position], origin=COMMAND_ORIGIN, ctl_num=ctl_num
                )
        except MmsError as exc:
            log.warning(f"[MMS-CMD] {cfg.position} {name} failed: {exc}")
            raise
        log.info(f"[MMS-CMD] {cfg.position} {name} done: {result}")
        return {
            "ctl_model": control.CTL_MODELS.get(result.ctl_model, str(result.ctl_model)),
            "ctl_num": result.ctl_num,
            "terminated": result.terminated,
            "duration_ms": round(result.duration * 1000),
        }

    def _load_commands(self) -> None:
        raw = state_file.read_json(self._commands_path)
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = raw.get("commands", raw.get("cmds", []))
        else:
            return

        if not isinstance(items, list):
            return

        loaded: Dict[str, MMSCommandConfig] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                cmd = MMSCommandConfig(
                    id=str(item["id"]),
                    name=str(item.get("name") or item["id"]),
                    ied_host=str(item["ied_host"]),
                    ied_port=int(item.get("ied_port", 102)),
                    domain=str(item["domain"]),
                    item=str(item["item"]),
                    position=str(item.get("position") or "closed"),
                )
            except (KeyError, TypeError, ValueError) as e:
                log.warning(f"[MMS-CMD] Command skipped (invalid data): {e}")
                continue
            loaded[cmd.id] = cmd

        with self._lock:
            self._commands = loaded
        if loaded:
            log.info(f"[MMS-CMD] {len(loaded)} command(s) reloaded from {self._commands_path}.")

    def _save_commands_locked(self) -> None:
        try:
            payload = [asdict(c) for c in self._commands.values()]
            state_file.write_json(self._commands_path, payload)
        except Exception as e:
            log.error(f"[MMS-CMD] Cannot save {self._commands_path}: {e}")

    # --- threads ---

    def _restart_worker(self, runtime: SubscriptionRuntime) -> None:
        """Replace the worker of a subscription (its first one, or after a change)."""
        with runtime.lifecycle:
            self._stop_worker_locked(runtime)
            with self._lock:
                if self._subs.get(runtime.config.id) is not runtime:
                    return  # deleted meanwhile
                worker = _Worker(runtime.config)
            runtime.last_error = None
            runtime.connected = False
            runtime.total_reports = 0
            runtime.reports_since_log = 0
            runtime.last_log_ts = time.time()
            worker.thread = threading.Thread(
                target=self._subscription_worker, args=(runtime, worker), daemon=True, name=f"mms-{runtime.config.id}"
            )
            runtime.worker = worker
            worker.thread.start()

    # --- saved state ---

    def _load_state(self) -> None:
        """Load the subscriptions from the JSON file, if any."""
        raw = state_file.read_json(self._state_path)
        if raw is None:
            return
        if not isinstance(raw, list):
            log.warning(f"[State] Unexpected format in {self._state_path}, ignored.")
            state_file.keep_copy(self._state_path)
            return
        known = set(SubscriptionConfig.__dataclass_fields__)
        skipped = False
        for item in raw:
            try:
                unknown = sorted(set(item) - known)
                cfg = SubscriptionConfig(**{k: v for k, v in item.items() if k in known})
            except (AttributeError, TypeError) as e:
                log.warning(f"[State] Invalid configuration skipped: {e}")
                skipped = True
                continue
            if unknown:  # written by a newer version
                log.warning(f"[State] Stream {cfg.id}: unknown field(s) ignored: {', '.join(map(str, unknown))}")
                skipped = True
            self._subs[cfg.id] = SubscriptionRuntime(config=cfg)
        if skipped:  # the next save would erase what was not understood
            state_file.keep_copy(self._state_path)
        if self._subs:
            log.info(f"[State] {len(self._subs)} stream(s) reloaded from {self._state_path}.")
            # Start the threads once every runtime is rebuilt
            for rt in list(self._subs.values()):
                self._restart_worker(rt)

    def _save_state_locked(self) -> None:
        """Save the subscriptions to the JSON file (lock already held)."""
        try:
            state_file.write_json(self._state_path, [asdict(rt.config) for rt in self._subs.values()])
        except (OSError, TypeError, ValueError) as e:
            log.error(f"[State] Cannot save {self._state_path}: {e}")

    # --- workers ---

    def _stop_workers(self, runtimes: "list[SubscriptionRuntime]") -> None:
        for rt in runtimes:  # all at once: each takes the time to release its blocks
            worker = rt.worker
            if worker is not None:
                worker.stop.set()
        for rt in runtimes:
            self._stop_worker(rt)

    def _stop_worker(self, runtime: SubscriptionRuntime) -> None:
        with runtime.lifecycle:
            self._stop_worker_locked(runtime)

    def _stop_worker_locked(self, runtime: SubscriptionRuntime) -> None:
        """Ask the worker to stop and wait while it disables its report control blocks.

        One that is still connecting holds no block: it is not waited for (up to 10 s),
        and closes its connection as soon as it is accepted.
        """
        worker = runtime.worker
        if worker is None or worker.thread is None:
            return
        worker.stop.set()
        worker.thread.join(timeout=5.0 if worker.client is not None else 0.2)
        client = worker.client
        if worker.thread.is_alive() and client is not None:
            client.close()
            worker.thread.join(timeout=2.0)
            if worker.thread.is_alive():
                log.warning(f"[MMS] Thread {worker.thread.name!r} did not stop in time.")

    def _subscription_worker(self, runtime: SubscriptionRuntime, worker: _Worker) -> None:
        """Connect, subscribe and process reports; reconnect with backoff until stopped."""
        cfg = worker.cfg

        def show(**fields: Any) -> None:
            """Update what the API gives, unless another worker has taken over."""
            if runtime.worker is worker:
                for name, value in fields.items():
                    setattr(runtime, name, value)

        scl_labels: Dict[str, list] = {}
        if cfg.scl:
            try:
                scl_labels, _, _ = parse_scl_data_set_members_with_components(cfg.scl)
                log.info(f"[SCL] {len(scl_labels)} data set key(s) loaded from {cfg.scl} (fallback labels)")
            except Exception as e:
                log.warning(f"[SCL] Cannot load {cfg.scl}: {e}")
        wanted = load_rcb_list(cfg.rcb_list)
        scl_ied = load_scl_ied(cfg)
        try:
            settings = reporting.rcb_settings(cfg.triggers, cfg.integrity_ms)
        except ValueError as e:
            show(last_error=str(e))
            log.error(f"[MMS] Stream {cfg.id}: {e}")
            return

        retry_delay = _RECONNECT_DELAY_INITIAL
        while not worker.stop.is_set():
            reports: "queue.Queue[pdu_types.InformationReport]" = queue.Queue()
            client: Optional[MmsClient] = None
            session: Optional[_Session] = None
            try:
                log.info(f"[MMS] Stream {cfg.id}: connecting to {cfg.ied_host}:{cfg.ied_port} ...")
                client = MmsClient.connect(cfg.ied_host, cfg.ied_port, timeout=10.0, on_information_report=reports.put)
                worker.client = client
                if worker.stop.is_set():
                    break
                show(connected=True)
                session = self._select_blocks(runtime, cfg, client, wanted, scl_ied, settings, scl_labels)
                self._enable_pending(worker, client, session, show)
                if session.enabled:
                    retry_delay = _RECONNECT_DELAY_INITIAL
                log.info(f"[Stream {cfg.id}] {len(session.enabled)} RCB enabled: "
                         f"{', '.join(str(r) for r in session.enabled)}")
                self._receive(runtime, worker, client, session, reports, show)
                if not worker.stop.is_set():
                    reason = client.wait_closed(0)
                    show(last_error=f"connection closed: {reason}")
                    log.warning(f"[Stream {cfg.id}] Connection closed ({reason}). Reconnecting...")
            except MmsError as e:
                if worker.stop.is_set():
                    break
                show(last_error=str(e))
                log.warning(f"[MMS] Stream {cfg.id}: {e}")
            except Exception as e:  # noqa: BLE001 - keep the stream alive
                if worker.stop.is_set():
                    break
                show(last_error=f"{type(e).__name__}: {e}")
                log.exception(f"[Stream {cfg.id}] Unexpected error: {type(e).__name__}: {e}")
            finally:
                if client is not None:
                    if session is not None and worker.stop.is_set() and client.is_connected:
                        self._disable_blocks(cfg, client, session.enabled)
                    client.close()
                worker.client = None
                show(connected=False)

            if worker.stop.is_set():
                break
            log.info(f"[MMS] Stream {cfg.id}: retrying in {retry_delay:.0f} s...")
            worker.stop.wait(retry_delay)
            retry_delay = min(retry_delay * 2.0, _RECONNECT_DELAY_MAX)

        log.info(f"[Stream {cfg.id}] Subscription thread stopped.")

    @staticmethod
    def _disable_blocks(cfg: SubscriptionConfig, client: MmsClient, enabled: "list[ObjectName]") -> None:
        for r in enabled:
            try:
                rcb.disable(client, r)
            except MmsError:
                pass
        if enabled:
            log.info(f"[Stream {cfg.id}] {len(enabled)} RCB disabled.")

    def _receive(
        self,
        runtime: SubscriptionRuntime,
        worker: _Worker,
        client: MmsClient,
        session: _Session,
        reports: "queue.Queue[pdu_types.InformationReport]",
        show: "Callable[..., None]",
    ) -> None:
        """Process the reports until the connection ends or the worker is stopped.

        Blocks another client was using are tried again now and then: nothing tells when they are free.
        """
        retry_at = time.monotonic() + _RETRY_BLOCKS_S
        while not worker.stop.is_set():
            try:
                message = reports.get(timeout=0.5)
            except queue.Empty:
                if not client.is_connected:
                    return
            else:
                self._handle_report(runtime, message, session.data_sets)
            if session.pending and time.monotonic() >= retry_at:
                self._enable_pending(worker, client, session, show)
                retry_at = time.monotonic() + _RETRY_BLOCKS_S

    def _select_blocks(
        self,
        runtime: SubscriptionRuntime,
        cfg: SubscriptionConfig,
        client: MmsClient,
        wanted: Optional[list],
        scl_ied: "Optional[scl.SclIed]",
        settings: "rcb.RcbSettings",
        scl_labels: Dict[str, list],
    ) -> _Session:
        """The blocks to subscribe to, none enabled yet."""
        groups = self._rcb_groups(cfg, client, scl_ied)
        plan, missing = reporting.plan_subscriptions(
            groups, patterns=reporting.parse_rcb_filter(cfg.rcb_filter), wanted=wanted, previous=runtime.rcb_items,
            first_instance=cfg.first_instance,
        )
        # The names of an rcb_list file are not written to the log, which any API client reads:
        # the path is the client's choice, so the file may be any file of the host.
        from_file = [i for i, name in enumerate(wanted or [], 1) if name in missing]
        if from_file:
            log.warning(f"[Stream {cfg.id}] {len(from_file)} name(s) of {cfg.rcb_list} match no report control block "
                        f"(entries {', '.join(map(str, from_file[:20]))}{', ...' if len(from_file) > 20 else ''})")
        for name in missing:
            if name not in (wanted or []):
                log.warning(f"[Stream {cfg.id}] no report control block matches {name}")
        log.info(f"[Stream {cfg.id}] {len(plan)} of {len(groups)} report control block(s) selected")
        error = None if plan else f"no report control block selected among the {len(groups)} of the IED"
        return _Session(settings, scl_labels, pending=plan, selection_error=error)

    def _enable_pending(
        self, worker: _Worker, client: MmsClient, session: _Session, show: "Callable[..., None]"
    ) -> None:
        """Enable a free instance of each block still waiting for one, its data set read first."""
        cfg = worker.cfg
        waiting, session.pending = session.pending, []
        errors: list[str] = []
        for i, candidates in enumerate(waiting):
            if worker.stop.is_set():
                session.pending += waiting[i:]
                return
            status, refused = self._enable_one(client, candidates, session)
            if status is None:
                session.pending.append(candidates)
                base = rcb.instance_base(str(candidates[0]))
                errors.append(f"{base}: every instance from {cfg.first_instance:02d} is in use"
                              + (f" ({refused})" if refused else ""))
                if errors[-1] not in session.logged:
                    session.logged.add(errors[-1])
                    log.warning(f"[Stream {cfg.id}] {errors[-1]}, tried again every {_RETRY_BLOCKS_S:.0f} s")
                continue
            session.enabled.append(status.rcb)
            data_set = session.data_sets.get(status.dat_set or "")
            log.info(f"[Stream {cfg.id}] {status.rcb.item} enabled "
                     f"(RptID {status.rpt_id}, {len(data_set.members) if data_set else 0} members)")
        show(
            rcb_items=[str(r) for r in session.enabled],
            last_error="; ".join(errors) or session.selection_error,
        )

    @staticmethod
    def _enable_one(
        client: MmsClient, candidates: "list[ObjectName]", session: _Session
    ) -> "tuple[Optional[rcb.RcbStatus], str]":
        """The instance enabled among ``candidates``, or None and why the last one refused."""
        refused = ""
        for option in rcb.usable(client, candidates):
            ds_ref = option.dat_set or ""
            if ds_ref and ds_ref not in session.data_sets:  # before enabling: the GI report follows at once
                session.data_sets[ds_ref] = reporting.load_data_set(client, ds_ref, session.scl_labels.get(ds_ref))
            try:
                rcb.enable(client, option.rcb, session.settings)
            except MmsError as e:
                refused = str(e)
                continue
            return option, ""
        return None, refused

    def _rcb_groups(
        self, cfg: SubscriptionConfig, client: MmsClient, scl_ied: "Optional[scl.SclIed]"
    ) -> "list[reporting.RcbGroup]":
        """The IED's report control blocks: from the SCL when it matches the IED, else asked to the IED."""
        ied_domains = client.get_name_list(OBJECT_CLASS_DOMAIN)
        if cfg.domain and cfg.domain not in ied_domains:
            raise MmsError(f"domain {cfg.domain} not on the IED at {cfg.ied_host}, which has {_list(ied_domains)}")
        wanted_domains = [cfg.domain] if cfg.domain else ied_domains
        if scl_ied is not None:
            known = [d for d in scl_ied.domains if d in wanted_domains]
            if known:
                groups = reporting.groups_from_scl(scl_ied, known)
                log.info(f"[Stream {cfg.id}] {len(groups)} report control block(s) of {scl_ied.name} from {cfg.scl}")
                return groups
            log.info(
                f"[Stream {cfg.id}] {cfg.scl} describes {scl_ied.name} ({_list(scl_ied.domains)}) but the IED at "
                f"{cfg.ied_host} has {_list(ied_domains)}: asking the IED instead"
            )
        groups: "list[reporting.RcbGroup]" = []
        for domain in wanted_domains:
            names = client.get_name_list(OBJECT_CLASS_NAMED_VARIABLE, domain)
            found = reporting.groups_from_names(domain, names)
            if found:
                log.info(f"[Stream {cfg.id}] {domain}: {len(found)} report control block(s) among {len(names)} names")
            groups += found
        return groups

    def _handle_report(
        self,
        runtime: SubscriptionRuntime,
        message: "pdu_types.InformationReport",
        data_sets: "Dict[str, reporting.DataSetInfo]",
    ) -> None:
        cfg = runtime.config
        if not is_report(message):
            log.info(f"[Stream {cfg.id}] informationReport {message.variables}: {message.results}")
            return
        try:
            report = decode_report(message)
        except MmsError as e:
            log.warning(f"[Stream {cfg.id}] undecodable report: {e}")
            return
        now = time.time()
        runtime.total_reports += 1
        runtime.reports_since_log += 1
        if now - runtime.last_log_ts >= 60.0:
            log.info(
                f"[Stream {cfg.id}] Status: {len(runtime.rcb_items)} RCB, {runtime.reports_since_log} "
                f"report(s) in the last {int(now - runtime.last_log_ts)} s."
            )
            runtime.reports_since_log = 0
            runtime.last_log_ts = now
        data_set = data_sets.get(report.data_set or "")
        if self._vm_url:
            push_lines(
                self._vm_url,
                reporting.report_to_lines(report, data_set),
                batch_interval_sec=self._vm_batch_ms / 1000.0 if self._vm_batch_ms > 0 else 0.0,
            )
        if cfg.debug:
            for line in reporting.format_report(report, data_set):
                log.info(line)


def _list(names: list[str], shown: int = 4) -> str:
    return ", ".join(names[:shown]) + (f" (+{len(names) - shown})" if len(names) > shown else "") if names else "none"


def load_scl_ied(cfg: SubscriptionConfig) -> "Optional[scl.SclIed]":
    """The IED of ``cfg.scl`` at ``cfg.ied_host`` (the only one of a CID), or None."""
    if not cfg.scl:
        return None
    try:
        ieds = scl.load_ieds(cfg.scl)
    except scl.SclError as e:
        log.warning(f"[SCL] {e}")
        return None
    ied = scl.find_ied(ieds, cfg.ied_host)
    if ied is None:
        log.warning(f"[SCL] {cfg.scl}: no IED at {cfg.ied_host} among {_list([i.name for i in ieds])}")
    elif ied.addresses and cfg.ied_host not in ied.addresses:
        log.info(f"[SCL] {cfg.scl}: {ied.name} is at {', '.join(ied.addresses)}, connecting to {cfg.ied_host}")
    return ied


def runtime_to_json(rt: SubscriptionRuntime) -> Dict[str, Any]:
    return {
        **config_to_json(rt.config),
        "connected": rt.connected,
        "last_error": rt.last_error,
        "rcb_items": list(rt.rcb_items),
    }


_RCB_LIST_MAX_BYTES = 1024 * 1024


def load_rcb_list(path: Optional[str]) -> Optional[list]:
    """Block names or groups from a text file (one per line, # comments); None = every group."""
    if not path:
        return None
    try:
        file = Path(path)
        if not file.is_file():
            raise OSError("not a regular file")
        if file.stat().st_size > _RCB_LIST_MAX_BYTES:
            raise OSError("too large for a list of names")
        lines = [line.strip() for line in file.read_text(encoding="utf-8").splitlines()]
    except (OSError, ValueError) as e:
        reason = "not a UTF-8 text" if isinstance(e, ValueError) else e.strerror or e
        log.warning(f"[RCB] Cannot read {path}: {reason}. Subscribing to every group.")
        return None
    return [line for line in lines if line and not line.startswith("#")] or None


class MMSServiceHandler(BaseHTTPRequestHandler):
    """The routes of mms_api at the root, and webui.html."""

    manager: SubscriptionManager  # set by main()

    def _handle(self) -> None:
        from mms.mms_api import handle_mms, serve_logs_sse

        path = self.path.split("?", 1)[0]
        if self.command == "GET" and path == "/healthz":
            http_json.send_json(self, 200, {"status": "ok"})
        elif self.command == "GET" and path in ("/", "/ui", "/index.html"):
            http_json.send_file(self, Path(__file__).resolve().parent / "webui.html", "text/html; charset=utf-8")
        elif self.command == "GET" and path == "/logs":
            serve_logs_sse(self)
        else:
            http_json.serve(self, lambda body: handle_mms(self.manager, path, self.command, body))

    do_GET = do_POST = do_PUT = do_DELETE = _handle

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        log.debug(f"[HTTP] {self.address_string()} - {format % args}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HTTP service that manages MMS report subscriptions and pushes them to VictoriaMetrics.",
    )
    parser.add_argument(
        "--listen-host",
        default="localhost",
        help="HTTP listen address (default localhost).",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=7050,
        help="HTTP listen port (default 7050).",
    )
    parser.add_argument(
        "--victoriametrics-url",
        metavar="URL",
        help="VictoriaMetrics URL (e.g. http://localhost:8428); without it, reports only go to the debug log.",
    )
    parser.add_argument(
        "--vm-batch-ms",
        type=int,
        default=5000,
        help="VictoriaMetrics batch interval in ms (default 5000).",
    )
    args = parser.parse_args()
    po_logging.setup()

    manager = SubscriptionManager(vm_url=args.victoriametrics_url, vm_batch_ms=args.vm_batch_ms)
    MMSServiceHandler.manager = manager

    server_address = (args.listen_host, args.listen_port)
    httpd = http_json.Server(server_address, MMSServiceHandler)
    log.info(
        f"MMS service on http://{args.listen_host}:{args.listen_port} "
        f"(VictoriaMetrics: {args.victoriametrics_url or 'off'}, batch={args.vm_batch_ms} ms)"
    )

    def on_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt  # systemd stop: same clean shutdown as Ctrl-C

    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("[Interrupt] MMS service stopped.")
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # a second one must not cut the release of the blocks
        manager.stop_all()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

