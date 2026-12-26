# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""GOOSE service: continuous stream publication with an HTTP API."""
from __future__ import annotations

import html as html_module
import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from open61850.data import encode_binary_time, encode_utc_time
from open61850.ethernet import mac_to_bytes

import http_json
import state_file
from iec_data import IECData, RawData, TimestampData, iec_data_from_json, iec_data_to_json

from .transport import FrameSender, _build_frame
from .types import GoosePDU

log = logging.getLogger(__name__)

# State files (in goose/)
_GOOSE_DIR = Path(__file__).resolve().parent.parent
STREAMS_PATH = _GOOSE_DIR / "streams.json"
RECENTS_PATH = _GOOSE_DIR / "recents.json"


@dataclass
class GooseStream:
    """Configuration of a continuously published GOOSE stream."""

    id: str
    iface: str
    src_mac: str
    dst_mac: str
    app_id: int
    vlan_id: Optional[int]
    vlan_priority: Optional[int]
    gocb_ref: str
    dat_set: str
    go_id: str
    ttl: int
    conf_rev: int
    simulation: bool
    nds_com: bool
    all_data: List[IECData]

    st_num: int = 1
    sq_num: int = 0
    next_send_time: float = field(default_factory=time.monotonic)
    current_interval_ms: float = 10.0
    # Time of the last stNum change: the GOOSE t, and the time written into
    # the timestamps of allData. Retransmissions differ only by sqNum.
    changed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # Why the last frame could not be sent (None: it was). Given by the API, not saved.
    last_error: Optional[str] = None

    def new_state(self, min_interval_ms: float) -> None:
        """A state change: stNum + 1, sqNum back to 0, fast retransmission restarts now."""
        self.st_num = (self.st_num + 1) & 0xFFFFFFFF or 1
        self.sq_num = 0
        self.changed_at = datetime.now(timezone.utc)
        self.next_send_time = time.monotonic()
        self.current_interval_ms = min_interval_ms

    @classmethod
    def _refresh_time_value(cls, v: IECData, now: datetime) -> IECData:
        """Set the timestamps of allData (typed and legacy raw) to ``now``."""
        if isinstance(v, TimestampData):
            return TimestampData(now)
        if isinstance(v, RawData):
            if v.tag == 0x91:
                # Keep the original length when it is over 8 bytes.
                base = encode_utc_time(now)
                if len(v.value) > 8:
                    return RawData(v.tag, base + v.value[8:])
                return RawData(v.tag, base[: len(v.value)] if v.value else base)
            if v.tag == 0x8C:
                base = encode_binary_time(now)
                return RawData(v.tag, base[: len(v.value)] if v.value else base)
        return v

    def to_pdu(self) -> GoosePDU:
        # Timestamps loaded from JSON or the CLI would be stale: they take the time
        # of the state change, which some IEDs check against t.
        live_all_data = [
            self._refresh_time_value(v, self.changed_at)
            for v in self.all_data
        ]
        return GoosePDU(
            gocb_ref=self.gocb_ref,
            time_allowed_to_live=self.ttl,
            dat_set=self.dat_set,
            go_id=self.go_id,
            timestamp=self.changed_at,
            st_num=self.st_num,
            sq_num=self.sq_num,
            simulation=self.simulation,
            conf_rev=self.conf_rev,
            nds_com=self.nds_com,
            num_dat_set_entries=len(live_all_data),
            all_data=live_all_data,
        )


def _stream_to_dict(s: GooseStream) -> Dict[str, Any]:
    return {
        "id": s.id,
        "iface": s.iface,
        "src_mac": s.src_mac,
        "dst_mac": s.dst_mac,
        "app_id": s.app_id,
        "vlan_id": s.vlan_id,
        "vlan_priority": s.vlan_priority,
        "gocb_ref": s.gocb_ref,
        "dat_set": s.dat_set,
        "go_id": s.go_id,
        "ttl": s.ttl,
        "conf_rev": s.conf_rev,
        "simulation": s.simulation,
        "nds_com": s.nds_com,
        "all_data": [iec_data_to_json(d) for d in s.all_data],
        "st_num": s.st_num,
        "sq_num": s.sq_num,
    }


def _stream_to_api(s: GooseStream) -> Dict[str, Any]:
    return {**_stream_to_dict(s), "last_error": s.last_error}


def _parse_all_data(raw: Any) -> List[IECData]:
    """Convert JSON values to IECData (ValueError if one stands for none); also accepts the old ["raw", tag, hex]."""
    if not isinstance(raw, list):
        raise ValueError(f"all_data: a list is expected, got {raw!r}")
    return [iec_data_from_json(item) for item in raw]


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name}: a non-empty string is expected, got {value!r}")
    return value


def _mac(name: str, value: Any) -> str:
    text = _text(name, value)
    try:
        mac_to_bytes(text)
    except ValueError:
        raise ValueError(f"{name}: invalid MAC address {text!r}") from None
    return text


def _whole(name: str, value: Any, low: int, high: int) -> int:
    """An integer between ``low`` and ``high``; its decimal or 0x text is accepted too."""
    try:
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise ValueError
        number = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        raise ValueError(f"{name}: an integer is expected, got {value!r}") from None
    if not low <= number <= high:
        raise ValueError(f"{name}: must be between {low} and {high}, got {number}")
    return number


def _flag(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name}: true or false is expected, got {value!r}")
    return value


_UINT32_MAX = 0xFFFFFFFF
_FIELD_CHECKS: Dict[str, Callable[[Any], Any]] = {
    "iface": lambda v: _text("iface", v).strip(),
    "src_mac": lambda v: _mac("src_mac", v),
    "dst_mac": lambda v: _mac("dst_mac", v),
    "app_id": lambda v: _whole("app_id", v, 0, 0xFFFF),
    "vlan_id": lambda v: None if v is None else _whole("vlan_id", v, 0, 0xFFF),
    "vlan_priority": lambda v: None if v is None else _whole("vlan_priority", v, 0, 7),
    "gocb_ref": lambda v: _text("gocb_ref", v),
    "dat_set": lambda v: _text("dat_set", v),
    "go_id": lambda v: _text("go_id", v),
    "ttl": lambda v: _whole("ttl", v, 1, _UINT32_MAX),
    "conf_rev": lambda v: _whole("conf_rev", v, 0, _UINT32_MAX),
    "simulation": lambda v: _flag("simulation", v),
    "nds_com": lambda v: _flag("nds_com", v),
    "all_data": _parse_all_data,
}
# Given by the API with each stream and set by the service: ignored when a client sends them back.
_READ_ONLY_FIELDS = frozenset({"id", "st_num", "sq_num", "last_error"})


def check_stream_fields(config: Dict[str, Any]) -> Dict[str, Any]:
    """The stream fields of ``config`` checked and converted; ValueError on the first bad one."""
    unknown = sorted(set(config) - set(_FIELD_CHECKS) - _READ_ONLY_FIELDS)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(unknown)}")
    return {name: check(config[name]) for name, check in _FIELD_CHECKS.items() if name in config}


def _stream_frame(s: GooseStream, pdu: Optional[GoosePDU] = None) -> bytes:
    return _build_frame(
        dst_mac=s.dst_mac,
        src_mac=s.src_mac,
        app_id=s.app_id,
        pdu=pdu if pdu is not None else s.to_pdu(),
        vlan_id=s.vlan_id,
        vlan_priority=s.vlan_priority,
    )


def _check_encodable(s: GooseStream) -> None:
    """Build one frame of the stream: what cannot be encoded is refused now, not at each send."""
    try:
        _stream_frame(s)
    except (TypeError, OverflowError) as exc:
        raise ValueError(f"cannot encode this stream: {exc}") from exc


class GooseService:
    """Continuous GOOSE stream publication, driven by an HTTP API."""

    IEC_MIN_MS = 10
    IEC_MAX_MS = 2000

    def __init__(
        self,
        host: str = "localhost",
        port: int = 7053,
    ) -> None:
        self.host = host
        self.port = port
        self._streams_path = STREAMS_PATH
        self._recents_path = RECENTS_PATH
        self._streams: Dict[str, GooseStream] = {}
        # Recently configured streams (10 at most).
        self._recent: List[Dict[str, Any]] = []
        self._streams_lock = threading.Lock()
        self._save_lock = threading.Lock()  # held for a whole save: the last one written is the newest
        self._stop = threading.Event()
        self._wake = threading.Event()  # a stream is due before the sender thread expects it
        self._sender = FrameSender()
        self._sender_thread: Optional[threading.Thread] = None
        self._http_server: Optional[HTTPServer] = None
        # Load the saved streams, if any.
        self._load_state()

    def add_stream(self, config: Dict[str, Any]) -> GooseStream:
        """Start a stream; ValueError when a field is missing or invalid."""
        fields = check_stream_fields(config)
        missing = [k for k in ("iface", "src_mac", "dst_mac", "app_id", "gocb_ref", "dat_set", "go_id") if k not in fields]
        if missing:
            raise ValueError(f"missing field(s): {', '.join(missing)}")
        fields = {"vlan_id": None, "vlan_priority": None, "ttl": 5000, "conf_rev": 1, "simulation": False,
                  "nds_com": False, "all_data": [], **fields}
        s = GooseStream(
            id=str(uuid.uuid4()),
            st_num=1,
            sq_num=0,
            next_send_time=time.monotonic(),
            current_interval_ms=float(max(self.IEC_MIN_MS, 1)),
            **fields,
        )
        _check_encodable(s)
        with self._streams_lock:
            self._streams[s.id] = s
        self._wake.set()

        # Add the stream to the recent ones when its configuration is new.
        self._remember_recent(_stream_to_dict(s))
        # Save outside the critical section to avoid blocking.
        self._save_state()
        return s

    def modify_stream(self, stream_id: str, updates: Dict[str, Any]) -> Optional[GooseStream]:
        """Change a stream, which is a new state (stNum + 1), even with the same values.

        None when there is no such stream. ValueError when a field is invalid or
        there is none to change: the stream goes on as it was.
        """
        fields = check_stream_fields(updates)
        with self._streams_lock:
            s = self._streams.get(stream_id)
            if s is None:
                return None
            if not fields:
                raise ValueError("no field to change")
            _check_encodable(replace(s, **fields))
            for name, value in fields.items():
                setattr(s, name, value)
            s.new_state(float(max(self.IEC_MIN_MS, 1)))
        self._wake.set()

        # Save outside the critical section.
        self._save_state()
        return s

    def delete_stream(self, stream_id: str) -> bool:
        with self._streams_lock:
            s = self._streams.pop(stream_id, None)

        if s is None:
            return False

        # The deleted stream goes to the recent ones.
        entry = _stream_to_dict(s)
        self._remember_recent(entry)
        self._save_state()
        return True

    def get_stream(self, stream_id: str) -> Optional[GooseStream]:
        with self._streams_lock:
            return self._streams.get(stream_id)

    def list_streams(self) -> List[GooseStream]:
        with self._streams_lock:
            return list(self._streams.values())

    def list_recent(self) -> List[Dict[str, Any]]:
        """The recently stopped streams."""
        with self._streams_lock:
            # Shallow copy so callers cannot change the list in place.
            return list(self._recent)

    def _remember_recent(self, entry: Dict[str, Any]) -> None:
        """Add an entry to the recent ones if it is really new.

        New means no entry of _recent has the same configuration (interface,
        addresses, GOOSE parameters), leaving out the id, the stNum/sqNum
        counters and all_data, which change over time for one logical stream.

        When the same configuration exists, its entry is replaced by the fresh
        snapshot (all_data included) and moved first.
        """
        with self._streams_lock:
            # Deduplication: compare the configuration without id/st_num/sq_num
            # and all_data, to keep one entry per logical stream.
            def _config_key(e: Dict[str, Any]) -> Dict[str, Any]:
                return {
                    k: e.get(k)
                    for k in (
                        "iface",
                        "src_mac",
                        "dst_mac",
                        "app_id",
                        "vlan_id",
                        "vlan_priority",
                        "gocb_ref",
                        "dat_set",
                        "go_id",
                        "ttl",
                        "conf_rev",
                        "simulation",
                        "nds_com",
                    )
                }

            new_key = _config_key(entry)
            for idx, e in enumerate(self._recent):
                if _config_key(e) == new_key:
                    # Same logical stream: refresh the snapshot (all_data, id, ...)
                    # and move it first, as the most recently deleted one.
                    self._recent.pop(idx)
                    self._recent.insert(0, entry)
                    self._recent = self._recent[:10]
                    return

            # Insert first and keep 10 entries.
            self._recent.insert(0, entry)
            self._recent = self._recent[:10]

    def _stream_from_saved(self, entry: Dict[str, Any], *, stream_id: str) -> GooseStream:
        """The stream of a saved entry; KeyError, TypeError or ValueError when it is incomplete."""
        return GooseStream(
            id=stream_id,
            iface=str(entry["iface"]),
            src_mac=str(entry["src_mac"]),
            dst_mac=str(entry["dst_mac"]),
            app_id=int(entry["app_id"]),
            vlan_id=entry.get("vlan_id"),
            vlan_priority=entry.get("vlan_priority"),
            gocb_ref=str(entry["gocb_ref"]),
            dat_set=str(entry["dat_set"]),
            go_id=str(entry["go_id"]),
            ttl=int(entry.get("ttl", 5000)),
            conf_rev=int(entry.get("conf_rev", 1)),
            simulation=bool(entry.get("simulation", False)),
            nds_com=bool(entry.get("nds_com", False)),
            all_data=_parse_all_data(entry.get("all_data", [])),
            st_num=int(entry.get("st_num", 1)),
            sq_num=int(entry.get("sq_num", 0)),
            next_send_time=time.monotonic(),
            current_interval_ms=float(max(self.IEC_MIN_MS, 1)),
        )

    def restart_from_recent(self, hist_id: str) -> bool:
        """Restart a stream from the recent ones."""
        with self._streams_lock:
            entry = None
            for e in self._recent:
                if str(e.get("id")) == hist_id:
                    entry = e
                    break
            if entry is None:
                return False

            # A stream with the same gocbRef already runs: do not restart.
            gref = str(entry.get("gocb_ref", ""))
            for s_active in self._streams.values():
                if s_active.gocb_ref == gref:
                    return False

            try:
                s = self._stream_from_saved(entry, stream_id=str(uuid.uuid4()))
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"recent stream {hist_id}: invalid data ({exc!r})") from exc
            s.new_state(float(max(self.IEC_MIN_MS, 1)))  # t is now: publish it as a new state
            self._streams[s.id] = s
        self._wake.set()

        self._save_state()
        return True

    # ------------------------------------------------------------------
    # Simple persistence on disk
    # ------------------------------------------------------------------

    def _save_state(self) -> None:
        """Save the streams and the recent ones to streams.json and recents.json.

        Call it outside `_streams_lock`: it takes the lock to copy the state,
        then writes to disk outside the critical section.
        """
        with self._save_lock:
            self._write_state()

    def _write_state(self) -> None:
        try:
            with self._streams_lock:
                streams = [_stream_to_dict(s) for s in self._streams.values()]
                recent = list(self._recent)
            for path, payload in [
                (self._streams_path, {"streams": streams}),
                (self._recents_path, {"recents": recent}),
            ]:
                state_file.write_json(path, payload)
        except (OSError, TypeError, ValueError) as e:
            log.error(f"[GOOSE] Cannot save the state: {e}")

    def _load_state(self) -> None:
        """Reload the streams from streams.json and recents.json.

        Each reloaded stream is a new state, saved at once: the next restart
        counts from its stNum.
        """
        complete = True  # everything on disk was read

        def saved(path: Path, *keys: str) -> List[Any]:
            nonlocal complete
            if not path.exists():
                return []
            content = state_file.read_json(path)
            entries = next((content[k] for k in keys if content.get(k)), []) if isinstance(content, dict) else None
            if isinstance(entries, list):
                return entries
            complete = False
            return []

        streams_data = saved(self._streams_path, "streams")
        recent_data = saved(self._recents_path, "recents", "recent")
        skipped = False

        with self._streams_lock:
            self._streams.clear()
            self._recent = []
            for item in streams_data:
                try:
                    s = self._stream_from_saved(item, stream_id=str(item["id"]))
                    # Restarted publisher: new t, so a new state (stNum + 1, sqNum 0).
                    s.new_state(float(max(self.IEC_MIN_MS, 1)))
                    self._streams[s.id] = s
                except (AttributeError, KeyError, TypeError, ValueError) as e:
                    log.warning(f"[GOOSE] Stream entry skipped (invalid data): {e}")
                    skipped = True

            # Reload the recent streams as they are (converted only when one
            # is restarted).
            for e in recent_data:
                if isinstance(e, dict):
                    self._recent.append(e)

            # With no recent streams but some configured ones, start _recent
            # from a snapshot of the current streams, so the Recent list is
            # not empty right after a restart.
            if not self._recent and self._streams:
                for s in list(self._streams.values())[:10]:
                    self._recent.append(_stream_to_dict(s))

        if skipped:
            state_file.keep_copy(self._streams_path)
        # Saving would erase from the files what could not be read.
        if complete and not skipped and self._streams:
            self._save_state()

    def _sender_loop(self) -> None:
        """Send what is due, then sleep until the next frame, or until a change wakes the thread."""
        while not self._stop.is_set():
            for s, pdu in self._due_frames(time.monotonic()):
                try:
                    self._send_one(s, pdu)
                    error = None
                except Exception as e:
                    error = str(e) or type(e).__name__
                if error != s.last_error:  # once, then silence until it changes: a stream retries every 2 s
                    if error is not None:
                        log.warning(f"[GOOSE] Cannot send stream {s.id} on {s.iface}: {error}")
                    else:
                        log.info(f"[GOOSE] Stream {s.id} is sent again on {s.iface}")
                    s.last_error = error
            self._wake.wait(self._seconds_to_next_frame(time.monotonic()))
            self._wake.clear()  # before the next _due_frames, which sees every change made until then

    def _seconds_to_next_frame(self, now: float) -> float:
        with self._streams_lock:
            due = min((s.next_send_time for s in self._streams.values()), default=now + 1.0)
        return max(0.0, min(due - now, 1.0))

    def _max_interval_ms(self, s: GooseStream) -> float:
        """Slowest retransmission: 2 s, and at least two messages per timeAllowedtoLive.

        With a longer interval the subscribers would declare the stream lost between two messages.
        """
        return max(float(self.IEC_MIN_MS), min(float(self.IEC_MAX_MS), s.ttl / 2.0))

    def _due_frames(self, now: float) -> List[tuple[GooseStream, GoosePDU]]:
        """Build the PDUs due at ``now`` and advance sqNum and the schedule.

        Done under the lock so that a state change (modify_stream) is never
        mixed with the counters of the frame being sent.
        """
        frames: List[tuple[GooseStream, GoosePDU]] = []
        with self._streams_lock:
            for s in self._streams.values():
                if s.next_send_time > now:
                    continue
                frames.append((s, s.to_pdu()))
                s.sq_num = (s.sq_num + 1) & 0xFFFFFFFF or 1  # 0 only right after a state change
                interval_ms = min(s.current_interval_ms, self._max_interval_ms(s))
                s.next_send_time = now + interval_ms / 1000.0
                s.current_interval_ms = interval_ms * 2.0
        return frames

    def _send_one(self, s: GooseStream, pdu: Optional[GoosePDU] = None) -> None:
        self._sender.send(s.iface, _stream_frame(s, pdu))

    def start(self) -> None:
        self.start_sender_only()
        handler = make_unified_handler(self)
        self._http_server = http_json.Server((self.host, self.port), handler)

        def run_server() -> None:
            assert self._http_server is not None
            self._http_server.serve_forever()

        t = threading.Thread(target=run_server, daemon=True)
        t.start()

    def start_sender_only(self) -> None:
        """Start only the GOOSE sender thread (no HTTP server)."""
        self._stop.clear()
        self._sender_thread = threading.Thread(target=self._sender_loop, daemon=True)
        self._sender_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._sender_thread is not None:
            self._sender_thread.join(timeout=2.0)
            self._sender_thread = None
        self._sender.close()
        if self._http_server:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None


def _handle_api(service: GooseService, path: str, method: str, body: Optional[bytes]) -> tuple[int, Dict[str, Any]]:
    try:
        data = json.loads(body) if body else {}
    except ValueError:  # malformed JSON or UTF-8
        return 400, {"error": "Invalid JSON"}
    if not isinstance(data, dict):
        return 400, {"error": "a JSON object is expected"}
    try:
        return _route_api(service, path, method, data)
    except ValueError as exc:
        return 400, {"error": str(exc)}


def _route_api(service: GooseService, path: str, method: str, data: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
    if path == "/streams" and method == "POST":
        return 201, _stream_to_api(service.add_stream(data))

    if path.startswith("/streams/") and path != "/streams/":
        stream_id = path.split("/", 2)[2].rstrip("/")
        if method == "GET":
            s = service.get_stream(stream_id)
            if s is None:
                return 404, {"error": "Not found"}
            return 200, _stream_to_api(s)
        if method == "PATCH":
            s = service.modify_stream(stream_id, data)
            if s is None:
                return 404, {"error": "Not found"}
            return 200, _stream_to_api(s)
        if method == "DELETE":
            ok = service.delete_stream(stream_id)
            if not ok:
                return 404, {"error": "Not found"}
            return 204, {}

    if path == "/streams" and method == "GET":
        streams = service.list_streams()
        return 200, {"streams": [_stream_to_api(s) for s in streams]}

    if path == "/recent" and method == "GET":
        recent = service.list_recent()
        return 200, {"recent": recent}

    if path.startswith("/recent/") and path.endswith("/restart") and method == "POST":
        parts = path.split("/")
        if len(parts) >= 3 and parts[2]:
            hist_id = parts[2]
            ok = service.restart_from_recent(hist_id)
            if not ok:
                return 404, {"error": "Not found or already running"}
            return 200, {"status": "ok"}
        return 404, {"error": "Not found"}

    return 404, {"error": "Not found"}


_TO_STREAMS = (303, "", "text/html; charset=utf-8", {"Location": "/streams"})


def _html(text: str, status: int = 200) -> tuple:
    return status, text, "text/html; charset=utf-8"


def make_unified_handler(service: GooseService) -> type:
    """One handler: API under /api/*, web UI at the root."""

    class UnifiedHandler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            path = urlparse(self.path).path or "/"
            if path.startswith("/api/"):
                http_json.serve(self, lambda body: _handle_api(service, path[4:], self.command, body))
            else:
                http_json.serve(self, lambda body: self._page(path, body))

        do_GET = do_POST = do_PATCH = do_DELETE = _handle

        def _page(self, path: str, body: Optional[bytes]) -> tuple:
            if self.command == "GET" and path in ("/", "/streams"):
                return self._streams_page()
            parts = path.strip("/").split("/")
            if len(parts) == 3:
                kind, stream_id, action = parts
                if self.command == "GET" and (kind, action) == ("streams", "edit"):
                    return self._edit_page(stream_id)
                if self.command == "POST":
                    if (kind, action) == ("streams", "edit"):
                        return self._save(stream_id, parse_qs((body or b"").decode("utf-8", "replace")))
                    if (kind, action) == ("streams", "delete"):
                        service.delete_stream(stream_id)
                        return _TO_STREAMS
                    if (kind, action) == ("recent", "restart"):
                        service.restart_from_recent(stream_id)
                        return _TO_STREAMS
            return _html("<h1>404 Not Found</h1>", 404)

        def _streams_page(self) -> tuple:
            streams = service.list_streams()
            recent = service.list_recent()

            _e = html_module.escape
            rows = []
            for s in streams:
                rows.append(
                    f"<tr>"
                    f"<td>{_e(s.id)}</td>"
                    f"<td>{_e(s.gocb_ref)}</td>"
                    f"<td>{_e(s.go_id)}</td>"
                    f"<td>{_e(s.src_mac)}</td>"
                    f"<td>{_e(s.dst_mac)}</td>"
                    f"<td class=\"actions\">"
                    f"<a href=\"/streams/{_e(s.id)}/edit\" class=\"btn btn--accent\">Edit</a>"
                    f" "
                    f"<form method=\"POST\" action=\"/streams/{_e(s.id)}/delete\" style=\"display:inline\" onsubmit=\"return confirm('Delete this stream?');\">"
                    f"<button type=\"submit\" class=\"btn btn--danger\">Delete</button>"
                    f"</form>"
                    f"</td>"
                    f"</tr>"
                )
            rows_html = "\n".join(rows) if rows else '<tr><td colspan="6" class="empty">No stream</td></tr>'

            recent_rows: List[str] = []
            active_grefs = {s.gocb_ref for s in streams}
            for r in recent:
                rid = r.get("id", "")
                gref = r.get("gocb_ref", "")
                can_restart = gref not in active_grefs and bool(gref)
                if can_restart:
                    action_html = (
                        f"<form method=\"POST\" action=\"/recent/{_e(rid)}/restart\" style=\"display:inline\">"
                        f"<button type=\"submit\" class=\"btn btn--accent\">Restart</button>"
                        f"</form>"
                    )
                else:
                    action_html = '<span class="muted">Already running</span>'

                # Every stream detail, as pretty-printed JSON.
                details_json = json.dumps(r, ensure_ascii=False, indent=2)
                details_html = html_module.escape(details_json)
                action_html += (
                    "<br><details class=\"details-row\"><summary>Details</summary>"
                    f"<pre>{details_html}</pre></details>"
                )

                recent_rows.append(
                    f"<tr>"
                    f"<td>{_e(rid)}</td>"
                    f"<td>{_e(gref)}</td>"
                    f"<td>{_e(r.get('go_id', ''))}</td>"
                    f"<td>{_e(r.get('src_mac', ''))}</td>"
                    f"<td>{_e(r.get('dst_mac', ''))}</td>"
                    f"<td class=\"actions\">{action_html}</td>"
                    f"</tr>"
                )
            recent_rows_html = (
                "\n".join(recent_rows) if recent_rows else '<tr><td colspan="6" class="empty">No recent stream</td></tr>'
            )

            html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GOOSE - Configured streams</title>
  <style>
    :root {{
      --bg: #1a1b26;
      --surface: #24283b;
      --text: #c0caf5;
      --muted: #565f89;
      --accent: #7aa2f7;
      --danger: #f7768e;
      --success: #9ece6a;
    }}
    * {{ box-sizing: border-box; }}
    body {{ background: var(--bg); color: var(--text); font-family: system-ui, sans-serif; margin: 0; padding: 1.5rem 2rem; }}
    h1 {{ font-size: 1.5rem; font-weight: 600; margin: 0 0 1rem 0; color: var(--accent); }}
    h2 {{ font-size: 1rem; font-weight: 600; margin: 0.75rem 0 0.5rem 0; color: var(--muted); }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .btn {{ display: inline-block; padding: 0.35rem 0.7rem; border-radius: 4px; font-size: 0.85rem; cursor: pointer; border: none; font-family: inherit; text-decoration: none; }}
    .btn--accent {{ background: var(--accent); color: var(--bg); }}
    .btn--accent:hover {{ opacity: 0.9; text-decoration: none; }}
    .btn--danger {{ background: var(--danger); color: var(--bg); }}
    .btn--danger:hover {{ opacity: 0.9; }}
    .muted {{ color: var(--muted); font-size: 0.9rem; }}
    .toolbar {{ display: flex; gap: 0.5rem; margin-bottom: 1rem; }}
    table {{ width: 100%; max-width: 1200px; border-collapse: collapse; background: var(--surface); border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 0.5rem 0.75rem; text-align: left; border-bottom: 1px solid rgba(255,255,255,0.06); }}
    th {{ background: rgba(0,0,0,0.2); font-weight: 600; color: var(--text); }}
    td.actions {{ white-space: nowrap; }}
    .recents-section {{ margin-top: 1.5rem; padding-top: 1rem; border-top: 1px solid var(--muted); }}
    .details-row summary {{ cursor: pointer; color: var(--accent); font-size: 0.9rem; }}
    .details-row pre {{ background: rgba(0,0,0,0.3); padding: 0.5rem; border-radius: 4px; font-size: 0.8rem; overflow-x: auto; margin: 0.25rem 0 0; }}
    .empty {{ color: var(--muted); font-style: italic; }}
  </style>
</head>
<body>
  <h1>Configured GOOSE streams</h1>
  <div class="toolbar">
    <a href="/streams" class="btn btn--accent">Refresh</a>
  </div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>gocbRef</th>
        <th>goID</th>
        <th>src_mac</th>
        <th>dst_mac</th>
        <th>Actions</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>

  <section class="recents-section">
    <h2>Recently configured streams</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>gocbRef</th>
          <th>goID</th>
          <th>src_mac</th>
          <th>dst_mac</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {recent_rows_html}
      </tbody>
    </table>
  </section>
</body>
</html>
"""
            return _html(html)

        def _edit_page(self, stream_id: str) -> tuple:
            s = service.get_stream(stream_id)
            if s is None:
                return _html("<h1>404 Not Found</h1>", 404)

            all_data_json = json.dumps(_stream_to_dict(s)["all_data"], ensure_ascii=False, indent=2)
            _e = html_module.escape

            html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Edit stream {_e(stream_id)}</title>
  <style>
    :root {{
      --bg: #1a1b26;
      --surface: #24283b;
      --text: #c0caf5;
      --muted: #565f89;
      --accent: #7aa2f7;
      --danger: #f7768e;
      --success: #9ece6a;
    }}
    * {{ box-sizing: border-box; }}
    body {{ background: var(--bg); color: var(--text); font-family: system-ui, sans-serif; margin: 0; padding: 1.5rem 2rem; max-width: 900px; }}
    h1 {{ font-size: 1.5rem; font-weight: 600; margin: 0 0 1rem 0; color: var(--accent); }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .btn {{ display: inline-block; padding: 0.35rem 0.7rem; border-radius: 4px; font-size: 0.9rem; cursor: pointer; border: none; font-family: inherit; text-decoration: none; }}
    .btn--accent {{ background: var(--accent); color: var(--bg); }}
    .btn--accent:hover {{ opacity: 0.9; text-decoration: none; }}
    .details-grid {{ display: grid; gap: 0.5rem; margin-bottom: 1rem; color: var(--muted); font-size: 0.9rem; }}
    label {{ display: block; margin-top: 0.75rem; font-weight: 600; color: var(--text); }}
    input[type=text], textarea {{ width: 100%; padding: 0.5rem 0.75rem; background: var(--surface); border: 1px solid var(--muted); border-radius: 4px; color: var(--text); font-family: inherit; }}
    input:focus, textarea:focus {{ outline: none; border-color: var(--accent); }}
    textarea {{ height: 12rem; font-family: monospace; font-size: 0.85rem; }}
    .readonly {{ opacity: 0.8; cursor: not-allowed; }}
    .form-actions {{ display: flex; gap: 0.5rem; margin-top: 1.5rem; }}
  </style>
</head>
<body>
  <h1>Edit the stream</h1>
  <div class="details-grid">
    <p><strong>ID:</strong> {_e(s.id)}</p>
    <p><strong>Interface:</strong> {_e(s.iface)} &nbsp; <strong>src_mac:</strong> {_e(s.src_mac)} &nbsp; <strong>dst_mac:</strong> {_e(s.dst_mac)}</p>
    <p><strong>APPID:</strong> 0x{s.app_id:04X}</p>
  </div>

  <form method="POST" action="/streams/{_e(s.id)}/edit">
    <label>gocbRef</label>
    <input type="text" name="gocb_ref" value="{_e(s.gocb_ref)}" class="readonly" readonly>

    <label>datSet</label>
    <input type="text" name="dat_set" value="{_e(s.dat_set)}" class="readonly" readonly>

    <label>goID</label>
    <input type="text" name="go_id" value="{_e(s.go_id)}" class="readonly" readonly>

    <label>TTL (ms)</label>
    <input type="text" name="ttl" value="{s.ttl}">

    <label>allData (JSON list of values and ['raw', tag, hex])</label>
    <textarea name="all_data_json">{_e(all_data_json)}</textarea>

    <div class="form-actions">
      <button type="submit" class="btn btn--accent">Save</button>
      <a href="/streams" class="btn" style="background:var(--surface);color:var(--text);border:1px solid var(--muted)">Cancel</a>
    </div>
  </form>
</body>
</html>
"""
            return _html(html)

        def _save(self, stream_id: str, form: Dict[str, List[str]]) -> tuple:
            try:
                updates: Dict[str, Any] = {}
                if form.get("ttl"):
                    updates["ttl"] = int(form["ttl"][0])
                if form.get("all_data_json"):
                    updates["all_data"] = json.loads(form["all_data_json"][0])
                if updates:
                    service.modify_stream(stream_id, updates)
            except ValueError as exc:  # malformed JSON too
                return _html(f"<h1>Invalid value</h1><p>{html_module.escape(str(exc))}</p>", 400)
            return _TO_STREAMS

        def log_message(self, format: str, *args: Any) -> None:  # type: ignore[override]
            pass

    return UnifiedHandler
