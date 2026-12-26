# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""JSON over http.server: what the HTTP services of po share.

:func:`serve` reads the body, calls the route and sends its answer. A route
that fails gives a 500 with a JSON error (the details go to the log), where
http.server alone would close the connection without an answer.

The API has no authentication: any client that reaches the port can use it.
One check protects the operator's browser: a page of another site cannot make
it change anything here (see :func:`from_another_site`).
"""

from __future__ import annotations

import json
import logging
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

MAX_BODY_BYTES = 4 * 1024 * 1024
JSON_TYPE = "application/json; charset=utf-8"

# What a route returns: (status, JSON payload) or (status, str or bytes, content type[, headers]).
Route = Callable[[Optional[bytes]], tuple]


class Server(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client that leaves in the middle of a request is no error of ours."""
        if not isinstance(sys.exc_info()[1], ConnectionError):
            log.exception(f"[HTTP] {client_address}")


class BadRequest(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def send_bytes(
    handler: BaseHTTPRequestHandler, status: int, body: bytes, content_type: str, headers: Optional[dict] = None
) -> None:
    handler.send_response(status)
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    if status != HTTPStatus.NO_CONTENT:
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if status != HTTPStatus.NO_CONTENT:
        handler.wfile.write(body)


def send_json(handler: BaseHTTPRequestHandler, status: int, payload: Any) -> None:
    body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    send_bytes(handler, status, body, JSON_TYPE)


def send_file(handler: BaseHTTPRequestHandler, path: Path, content_type: str) -> None:
    try:
        body = path.read_bytes()
    except OSError as exc:
        send_json(handler, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{path.name}: {exc.strerror}"})
        return
    send_bytes(handler, HTTPStatus.OK, body, content_type)


def from_another_site(handler: BaseHTTPRequestHandler) -> bool:
    """Whether a browser sends this request for a page of another site.

    Browsers name the page's site in Origin and let no script change it, nor
    Sec-Fetch-Site. curl and the command lines send neither, and pass. Behind a
    reverse proxy, the proxy has to forward Host, or set X-Forwarded-Host.
    """
    origin = handler.headers.get("Origin")
    if not origin or handler.headers.get("Sec-Fetch-Site") == "same-origin":
        return False
    site = urlsplit(origin)
    port = {"http": ":80", "https": ":443"}.get(site.scheme, "")
    names = {site.netloc.lower(), site.netloc.lower().removesuffix(port) if port else ""}
    hosts = {(handler.headers.get(name) or "").lower() for name in ("Host", "X-Forwarded-Host")}
    hosts |= {h.removesuffix(port) for h in hosts if port}
    return not (names & hosts - {""})


def read_body(handler: BaseHTTPRequestHandler) -> Optional[bytes]:
    text = handler.headers.get("Content-Length") or "0"
    if not text.isdigit():
        raise BadRequest(HTTPStatus.BAD_REQUEST, "invalid Content-Length")
    length = int(text)
    if length > MAX_BODY_BYTES:
        raise BadRequest(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"body over {MAX_BODY_BYTES} bytes")
    return handler.rfile.read(length) if length else None


def serve(handler: BaseHTTPRequestHandler, route: Route) -> None:
    """Answer the request with what ``route(body)`` returns."""
    try:
        if handler.command not in ("GET", "HEAD") and from_another_site(handler):
            raise BadRequest(HTTPStatus.FORBIDDEN, f"request from another site ({handler.headers.get('Origin')})")
        answer = route(read_body(handler))
    except BadRequest as exc:
        handler.close_connection = True  # the body was not read
        answer = (exc.status, {"error": str(exc)})
    except Exception as exc:  # noqa: BLE001 - the client gets an answer, the log the traceback
        log.exception(f"[HTTP] {handler.command} {handler.path}")
        answer = (HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"internal error: {type(exc).__name__}: {exc}"})
    try:
        if len(answer) > 2:
            status, body, content_type, *headers = answer
            send_bytes(handler, status, body.encode("utf-8") if isinstance(body, str) else body, content_type, *headers)
        else:
            send_json(handler, *answer)
    except ConnectionError:
        pass  # the client left
