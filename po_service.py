#!/usr/bin/env python3
# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""
Unified PO service: MMS, GOOSE, SV Generator, SV Listener on one port (7050).

Routes:
  - /healthz           -> health check
  - /                  -> unified web UI (MMS, GOOSE, SV, SV Listener, GOOSE Listener, Stress tabs)
  - /api/mms/*         -> MMS API (subscriptions, recents, SSE log)
  - /api/goose/*       -> GOOSE API (streams, recent, restart)
  - /api/sv/*          -> SV API (flows, recents)
  - /api/svview/*      -> proxy to the SV Listener (with --svview-interface)
  - /api/gooselistener/* -> GOOSE Listener (with --svview-interface)
  - /api/stress/*      -> node stress test (SSH + stress-ng)
"""
from __future__ import annotations

import argparse
import logging
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler
from http import HTTPStatus
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "goose"))
sys.path.insert(0, str(ROOT / "svgenerator"))

# Imports once the path is set
import http_json
import po_logging
from mms.mms_service import SubscriptionManager
from mms.mms_api import handle_mms, serve_logs_sse
from goose61850.service import GooseService, _handle_api as goose_handle_api
from svgenerator.sv_api import handle_sv, init_sv_api

log = logging.getLogger("po_service")

sys.path.insert(0, str(ROOT / "goose_listener"))
from goose_listener_api import (  # noqa: E402
    configure_goose_listener,
    configure_sv_flows_getter,
    handle_goose_listener,
    restore_goose_listener_analysis,
)

from stress.stress_api import handle_stress  # noqa: E402
from stress.stress_service import get_stress_manager  # noqa: E402


class UnifiedHandler(BaseHTTPRequestHandler):
    manager: SubscriptionManager
    goose_service: GooseService
    svview_port: int | None = None

    def _handle(self) -> None:
        path = self.path.split("?", 1)[0]
        if self.command == "GET" and path in ("/", "/index.html", "/ui"):
            http_json.send_file(self, ROOT / "unified_ui.html", "text/html; charset=utf-8")
        elif self.command == "GET" and path == "/api/mms/logs":
            serve_logs_sse(self)
        else:
            http_json.serve(self, lambda body: self._route(path, body))

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    def _route(self, path: str, body: bytes | None) -> tuple:
        """The module of ``/api/<module>/...`` answers for what follows its name."""
        if path == "/healthz":
            return HTTPStatus.OK, {"status": "ok"}
        method = self.command
        _, query = (self.path.split("?", 1) + [""])[:2]
        module, _, rest = path.removeprefix("/api/").partition("/")
        if path.startswith("/api/"):
            sub = f"/{rest}"
            if module == "mms":
                return handle_mms(self.manager, sub, method, body)
            if module == "goose":
                return goose_handle_api(self.goose_service, sub, method, body)
            if module == "gooselistener":
                return handle_goose_listener(sub, method, body)
            if module == "sv":
                return handle_sv(sub, method, body)
            if module == "svview":
                return self._proxy_to_svview(sub, query, method, body)
            if module == "stress":
                return handle_stress(sub, method, body, query)
        return HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}

    def _proxy_to_svview(self, path: str, query: str, method: str, body: bytes | None) -> tuple:
        """The answer of the SV Listener Flask app."""
        if self.svview_port is None:
            return HTTPStatus.SERVICE_UNAVAILABLE, {"error": "SV Listener not configured (--svview-interface)"}
        req = Request(f"http://127.0.0.1:{self.svview_port}{path}{'?' + query if query else ''}", data=body, method=method)
        for name in ("Content-Type", "Accept"):
            value = self.headers.get(name)
            if value:
                req.add_header(name, value)
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, resp.read(), resp.headers.get("Content-Type", http_json.JSON_TYPE)
        except HTTPError as exc:
            return exc.code, exc.read(), exc.headers.get("Content-Type", http_json.JSON_TYPE)
        except (URLError, OSError) as exc:
            return HTTPStatus.BAD_GATEWAY, {"error": f"SV Listener: {exc}"}

    def log_message(self, format: str, *args: object) -> None:
        # One line per request (the UI polls every second): shown at DEBUG only.
        log.debug(f"[HTTP] {self.address_string()} - {format % args}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified PO service (MMS, GOOSE, SV) on port 7050."
    )
    parser.add_argument(
        "--listen-host",
        default="0.0.0.0",
        help="Listen address (default 0.0.0.0).",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=7050,
        help="Listen port (default 7050).",
    )
    parser.add_argument(
        "--victoriametrics-url",
        metavar="URL",
        help="VictoriaMetrics URL for MMS reports.",
    )
    parser.add_argument(
        "--vm-batch-ms",
        type=int,
        default=5000,
        help="VictoriaMetrics batch interval in ms (default 5000).",
    )
    parser.add_argument(
        "--svview-interface",
        metavar="IFACE",
        help="Process bus interface for the SV and GOOSE listeners.",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="DEBUG, INFO, WARNING or ERROR (default: $PO_LOG_LEVEL or INFO); DEBUG also logs every HTTP request.",
    )
    args = parser.parse_args()
    po_logging.setup(args.log_level)

    svview_port: int | None = None
    if args.svview_interface:
        sys.path.insert(0, str(ROOT))
        from svlistener_view.sv_listener_view import create_svview_app

        svview_app = create_svview_app(args.svview_interface)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        svview_port = sock.getsockname()[1]
        _svview_fd = sock.fileno()

        def run_svview() -> None:
            from werkzeug.serving import make_server
            srv = make_server("127.0.0.1", svview_port, svview_app, threaded=True, fd=_svview_fd)
            sock.close()  # werkzeug duplicated the fd with socket.fromfd()
            srv.serve_forever()

        t = threading.Thread(target=run_svview, daemon=True)
        t.start()
        UnifiedHandler.svview_port = svview_port
        configure_goose_listener(args.svview_interface)
        log.info(f"SV Listener on http://127.0.0.1:{svview_port} (proxy /api/svview)")
        log.info(f"GOOSE Listener on {args.svview_interface} (/api/gooselistener)")

    manager = SubscriptionManager(
        vm_url=args.victoriametrics_url,
        vm_batch_ms=args.vm_batch_ms,
    )
    UnifiedHandler.manager = manager

    goose = GooseService(host="127.0.0.1", port=0)  # no HTTP server of its own
    goose.start_sender_only()
    UnifiedHandler.goose_service = goose

    init_sv_api()

    def _sv_flows_for_listener():
        from sv_service import list_flows_for_listener

        return list_flows_for_listener()

    configure_sv_flows_getter(_sv_flows_for_listener)

    restore_goose_listener_analysis()

    server_address = (args.listen_host, args.listen_port)
    httpd = http_json.Server(server_address, UnifiedHandler)
    log.info(f"PO service on http://{args.listen_host}:{args.listen_port} (MMS, GOOSE, SV, Stress)")

    def _on_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt  # systemd stop: same clean shutdown as Ctrl-C

    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("Stopping.")
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # a second one must not cut the release of the RCBs
        manager.stop_all()  # disable and release the RCBs so the next start finds them free
        goose.stop()
        get_stress_manager().shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
