# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""GOOSE Listener API, served by po_service."""
from __future__ import annotations

import json
import math
from http import HTTPStatus
from typing import Any, Optional, Union
from urllib.parse import unquote

GooseListenerResponse = Union[
    tuple[int, Any],
    tuple[int, str, str],
    tuple[int, bytes, str],
]

from goose_listener_service import (
    get_goose_listener,
    init_goose_listener,
    set_sv_flows_getter,
    _normalize_event_filter,
    _targets_from_payload,
)


def handle_goose_listener(path: str, method: str, body: bytes | None) -> GooseListenerResponse:
    mgr = get_goose_listener()
    if mgr is None:
        return HTTPStatus.SERVICE_UNAVAILABLE, {
            "error": "GOOSE Listener not configured (--svview-interface)",
        }

    path = (path or "/").rstrip("/") or "/"
    data: dict = {}
    if body and method in ("POST", "PUT", "PATCH"):
        try:
            data = json.loads(body)
        except ValueError:
            return HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"}
        if not isinstance(data, dict):
            return HTTPStatus.BAD_REQUEST, {"error": "a JSON object is expected"}
    try:
        return _route(mgr, path, method, data)
    except ValueError as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc)}


def _number(data: dict, name: str) -> Optional[float]:
    value = data.get(name)
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = math.nan
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a number")
    return number


def _route(mgr: Any, path: str, method: str, data: dict) -> GooseListenerResponse:
    if path == "/status" and method == "GET":
        return HTTPStatus.OK, mgr.status()

    if path == "/scan" and method == "POST":
        duration_s = _number(data, "duration_s")
        err = mgr.start_scan(duration_s=5.0 if duration_s is None else duration_s)
        if err:
            return HTTPStatus.CONFLICT, {"error": err}
        return HTTPStatus.OK, mgr.scan_status()

    if path == "/scan" and method == "GET":
        return HTTPStatus.OK, mgr.scan_status()

    if path == "/analysis/start" and method == "POST":
        targets = _targets_from_payload(data.get("targets") or [])
        event_filter = _normalize_event_filter(
            str(data.get("event_filter") or "trips_only").strip()
        )
        err = mgr.start_analysis(targets, event_filter=event_filter)
        if err:
            return HTTPStatus.BAD_REQUEST, {"error": err}
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/targets" and method == "POST":
        targets = _targets_from_payload(data.get("targets") or [])
        err = mgr.set_targets(targets)
        if err:
            return HTTPStatus.BAD_REQUEST, {"error": err}
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/filter" and method == "POST":
        event_filter = _normalize_event_filter(str(data.get("event_filter") or "").strip())
        err = mgr.set_event_filter(event_filter)
        if err:
            return HTTPStatus.BAD_REQUEST, {"error": err}
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/problems/clear" and method == "POST":
        mgr.clear_problems()
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/problems" and method == "POST":
        err = mgr.set_problem_config(cycle_s=_number(data, "cycle_s"), threshold_ms=_number(data, "threshold_ms"))
        if err:
            return HTTPStatus.BAD_REQUEST, {"error": err}
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/demo-delay" and method == "POST":
        err = mgr.inject_demo_delay(
            gocb_ref=str(data.get("gocb_ref") or "").strip() or None,
            go_id=str(data.get("go_id") or "").strip() or None,
        )
        if err:
            return HTTPStatus.CONFLICT, {"error": err}
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/stop" and method == "POST":
        mgr.stop_analysis()
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/reset" and method == "POST":
        mgr.reset_session()
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis" and method == "GET":
        return HTTPStatus.OK, mgr.analysis_status()

    if path == "/analysis/events/export" and method == "GET":
        return HTTPStatus.OK, mgr.export_events_txt(), "text/plain; charset=utf-8"

    if path == "/analysis/problems/export" and method == "GET":
        return HTTPStatus.OK, mgr.export_problems_txt(), "text/plain; charset=utf-8"

    if path == "/analysis/dumps" and method == "GET":
        return HTTPStatus.OK, mgr.list_ring_dumps()

    if method == "GET" and path.startswith("/analysis/dumps/") and path.endswith("/pcap"):
        pcap = mgr.read_ring_dump_bytes(unquote(path[len("/analysis/dumps/") : -len("/pcap")]))
        if pcap is None:
            return HTTPStatus.NOT_FOUND, {"error": "dump not found"}
        return HTTPStatus.OK, pcap, "application/vnd.tcpdump.pcap"

    return HTTPStatus.NOT_FOUND, {"error": "unknown route"}


def configure_goose_listener(iface: Optional[str]) -> None:
    if iface:
        init_goose_listener(iface)


def configure_sv_flows_getter(fn) -> None:
    set_sv_flows_getter(fn)


def restore_goose_listener_analysis() -> None:
    """Restart the saved analysis once the service is ready (after SV/GOOSE init)."""
    mgr = get_goose_listener()
    if mgr is not None:
        mgr.restore_analysis_if_needed()
