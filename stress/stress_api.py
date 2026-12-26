# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Stress test API, served by po_service."""
from __future__ import annotations

import json
from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qs

from .stress_service import StressManager, get_stress_manager


def handle_stress(path: str, method: str, body: bytes | None, query: str = "") -> tuple[int, Any]:
    mgr = get_stress_manager()
    path = (path or "/").rstrip("/") or "/"
    data: dict[str, Any] = {}
    if body and method in ("POST", "PUT", "PATCH"):
        try:
            data = json.loads(body)
        except ValueError:
            return HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"}
        if not isinstance(data, dict):
            return HTTPStatus.BAD_REQUEST, {"error": "a JSON object is expected"}
    try:
        return _route(mgr, path, method, data, query)
    except ValueError as exc:
        return HTTPStatus.BAD_REQUEST, {"error": str(exc)}


def _whole(data: dict[str, Any], name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(data.get(name) or default)
    except (TypeError, ValueError):
        value = low - 1
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def _names(data: dict[str, Any], name: str, default: list) -> list:
    value = data.get(name) or default
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    return value


def _route(mgr: StressManager, path: str, method: str, data: dict[str, Any], query: str) -> tuple[int, Any]:
    if path == "/status" and method == "GET":
        key = (parse_qs(query).get("key") or [""])[0].strip() or None
        return HTTPStatus.OK, mgr.status(key)

    if path == "/hosts" and method == "GET":
        return HTTPStatus.OK, {"hosts": mgr.hosts()}

    if path == "/hosts" and method in ("PUT", "POST"):
        hosts = data.get("hosts")
        if not isinstance(hosts, list):
            return HTTPStatus.BAD_REQUEST, {"error": "hosts must be a list"}
        return HTTPStatus.OK, {"hosts": mgr.save_hosts(hosts)}

    if path == "/connect" and method == "POST":
        result = mgr.connect(
            host=str(data.get("host") or "").strip(),
            port=data.get("port") or 22,
            user=str(data.get("user") or "root"),
            identity=str(data.get("identity") or ""),
            password=str(data.get("password") or ""),
            name=str(data.get("name") or ""),
            force_ssh=bool(data.get("force_ssh")),
        )
        if result.get("error"):
            return HTTPStatus.BAD_GATEWAY, result
        return HTTPStatus.OK, result

    if path == "/start" and method == "POST":
        spec = {
            "cpus": [_whole({"cpus": c}, "cpus", 0, 0, 65535) for c in _names(data, "cpus", [])],
            "workloads": _names(data, "workloads", ["cpu"]),
            "cpu_load": _whole(data, "cpu_load", 100, 1, 100),
            "timeout_s": _whole(data, "timeout_s", 0, 0, 8640000),
        }
        key = str(data.get("key") or "").strip() or None
        result = mgr.start(spec, key=key)
        if result.get("error"):
            return HTTPStatus.CONFLICT, result
        return HTTPStatus.OK, result

    if path == "/stop" and method == "POST":
        key = str(data.get("key") or "").strip() or None
        result = mgr.stop(key)
        if result.get("error"):
            return HTTPStatus.CONFLICT, result
        return HTTPStatus.OK, result

    if path == "/disconnect" and method == "POST":
        key = str(data.get("key") or "").strip() or None
        stop_stress = bool(data.get("stop_stress"))
        return HTTPStatus.OK, mgr.disconnect(key, stop_stress=stop_stress)

    if path == "/select" and method == "POST":
        key = str(data.get("key") or "").strip()
        if not key:
            return HTTPStatus.BAD_REQUEST, {"error": "key is required"}
        result = mgr.select(key)
        if result.get("error"):
            return HTTPStatus.NOT_FOUND, result
        return HTTPStatus.OK, result

    return HTTPStatus.NOT_FOUND, {"error": "unknown route"}
