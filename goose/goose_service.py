#!/usr/bin/env python3
# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""GOOSE service entry point (HTTP API and continuous publication)."""
from __future__ import annotations

import argparse
import logging
import pathlib
import signal
import sys
import threading

ROOT = pathlib.Path(__file__).resolve().parent
for _path in (ROOT.parent, ROOT):  # iec_data and http_json are at the root of the repository
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from goose61850.service import GooseService  # noqa: E402

log = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the GOOSE service (HTTP API and continuous stream publication).",
    )
    parser.add_argument(
        "--host",
        default="localhost",
        help="HTTP API listen address (default localhost).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=7053,
        help="HTTP API listen port (default 7053).",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    service = GooseService(host=args.host, port=args.port)
    service.start()

    stop_event = threading.Event()

    def on_signal(sig: int, frame: object) -> None:
        service.stop()
        stop_event.set()

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    log.info(f"GOOSE service on http://{args.host}:{args.port} (API /api/streams, web UI /); Ctrl+C to stop")

    while not stop_event.wait(0.5):  # a signal taken by another thread wakes no wait without a timeout
        pass


if __name__ == "__main__":
    main()
