# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""
SV Generator API without FastAPI, served by the unified service.
Routes: /flows, /flows/recents, /flows/{name}
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import unquote

# Put this directory on the import path
_here = Path(__file__).resolve().parent
if str(_here) not in sys.path:
    sys.path.insert(0, str(_here))

import sv_service  # noqa: E402


def init_sv_api() -> None:
    """Set up the SV API (configuration, recent flows) without uvicorn."""
    sv_service.init_flows()


def handle_sv(path: str, method: str, body: bytes | None) -> tuple[int, dict | list]:
    """
    Handle one SV API request.
    path: the path after /api/sv, as received (e.g. "/flows", "/flows/recents", "/flows/my%20flow")
    method: GET, POST, PUT, DELETE
    body: raw body (JSON for POST/PUT)
    Returns (status_code, JSON-serialisable body).
    """
    path = (path or "/").rstrip("/") or "/"
    data: dict = {}
    if method in ("POST", "PUT"):
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return 400, {"detail": "Invalid JSON"}
        if not isinstance(data, dict):
            return 400, {"detail": "A JSON object is expected"}
    try:
        return _route(path, method, data)
    except sv_service.FlowError as exc:
        return exc.status, {"detail": exc.detail}


def _route(path: str, method: str, data: dict) -> tuple[int, dict | list]:
    if path == "/flows":
        if method == "GET":
            return 200, sv_service.list_states()
        if method == "POST":
            return 201, sv_service.create(data)
        if method == "DELETE":
            sv_service.delete_all()
            return 200, {"status": "ok"}
    elif path == "/flows/recents":
        if method == "GET":
            return 200, sv_service.list_recents()
    elif path.startswith("/flows/"):
        name = unquote(path[len("/flows/"):])
        if method == "GET":
            return 200, sv_service.get_state(name)
        if method == "PUT":
            return 200, sv_service.replace(name, data)
        if method == "DELETE":
            sv_service.delete(name)
            return 200, {"status": "ok"}
    return 404, {"detail": "Not found"}
