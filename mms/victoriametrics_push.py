# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Batched push of Prometheus lines to VictoriaMetrics (POST /api/v1/import/prometheus).

Lines are buffered per URL and sent by a thread, at most every interval
(``--vm-batch-ms``, 5 s in the services) or as soon as 500 are waiting. The
caller never waits for the network. While VictoriaMetrics cannot be reached
the lines stay in memory, up to 200,000, the oldest dropped first; they carry
their own timestamp, so nothing is lost when they arrive late.
"""

from __future__ import annotations

import collections
import http.client
import logging
import threading
import urllib.error
import urllib.request
from typing import Deque, Dict, List, Optional

log = logging.getLogger(__name__)

DEFAULT_BATCH_INTERVAL_SEC = 0.2
DEFAULT_BATCH_SIZE_MAX = 500
MAX_WAITING_LINES = 200_000
LINES_PER_POST = 5_000
POST_TIMEOUT_S = 15.0
RETRY_DELAY_MAX_S = 30.0


def _post(base_url: str, lines: List[str], timeout: float = POST_TIMEOUT_S) -> Optional[str]:
    """Send lines in one HTTP request. None when it is over, else why to try again.

    Over means accepted, or refused for good (HTTP 4xx): the same lines would be refused again.
    """
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/v1/import/prometheus",
        data="\n".join(lines).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "text/plain; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return None
    except urllib.error.HTTPError as err:
        if 400 <= err.code < 500 and err.code not in (408, 429):
            log.warning(f"[VictoriaMetrics] {len(lines)} line(s) refused: HTTP {err.code} {err.reason}")
            return None
        return f"HTTP {err.code} {err.reason}"
    except (OSError, http.client.HTTPException) as err:  # URLError, a reset, a timeout, a closed connection
        return str(err) or type(err).__name__


class _Batcher:
    """Buffer of lines for one URL, sent by a background thread."""

    _instances: Dict[str, "_Batcher"] = {}
    _lock = threading.Lock()

    def __init__(self, base_url: str, interval_sec: float, max_lines: int) -> None:
        self.base_url = base_url.rstrip("/")
        self.interval_sec = interval_sec
        self.max_lines = max_lines
        self._buffer: Deque[str] = collections.deque()
        self._full = threading.Condition()  # guards the buffer, notified when it is worth sending
        self._sending = threading.Lock()  # one request at a time, in order
        self._thread: Optional[threading.Thread] = None
        self._error: Optional[str] = None  # why the last request failed
        self._dropped = 0

    @classmethod
    def get(cls, base_url: str, interval_sec: float, max_lines: int) -> "_Batcher":
        with cls._lock:
            if base_url not in cls._instances:
                cls._instances[base_url] = cls(base_url, interval_sec, max_lines)
            return cls._instances[base_url]

    def add(self, lines: List[str]) -> None:
        with self._full:
            self._buffer.extend(lines)
            self._drop_oldest()
            if len(self._buffer) >= self.max_lines:
                self._full.notify()
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, daemon=True, name="victoriametrics-push")
                self._thread.start()

    def _drop_oldest(self) -> None:
        while len(self._buffer) > MAX_WAITING_LINES:
            self._buffer.popleft()
            self._dropped += 1

    def _run(self) -> None:
        delay = self.interval_sec
        while True:
            with self._full:
                # After a failure a full buffer does not shorten the wait.
                self._full.wait_for(lambda: self._error is None and len(self._buffer) >= self.max_lines, timeout=delay)
            try:
                sent = self.flush()
            except Exception:  # noqa: BLE001 - this thread must outlive any bug: nothing starts another
                log.exception("[VictoriaMetrics] push")
                sent = False
            delay = self.interval_sec if sent else min(max(delay, 1.0) * 2.0, RETRY_DELAY_MAX_S)

    def flush(self, timeout: float = POST_TIMEOUT_S) -> bool:
        """Send the buffered lines now; False when some are kept for later."""
        if not self._sending.acquire(timeout=timeout):
            return False
        try:
            while True:
                with self._full:
                    lines = [self._buffer.popleft() for _ in range(min(len(self._buffer), LINES_PER_POST))]
                if not lines:
                    return True
                error = _post(self.base_url, lines, timeout)
                if error is not None:
                    self._keep(lines, error)
                    return False
                if self._error is not None:
                    self._error = None
                    dropped, self._dropped = self._dropped, 0
                    log.info("[VictoriaMetrics] push works again"
                             + (f", {dropped} line(s) lost (buffer full)" if dropped else ""))
        finally:
            self._sending.release()

    def _keep(self, lines: List[str], error: str) -> None:
        with self._full:
            self._buffer.extendleft(reversed(lines))
            self._drop_oldest()
        if self._error is None:  # once per outage
            log.warning(f"[VictoriaMetrics] push failed: {error}; the lines are kept and sent again")
        self._error = error


def push_lines(
    base_url: str,
    lines: List[str],
    *,
    batch_interval_sec: float = DEFAULT_BATCH_INTERVAL_SEC,
    batch_max_lines: int = DEFAULT_BATCH_SIZE_MAX,
) -> None:
    """Queue Prometheus lines for VictoriaMetrics; an interval of 0 sends them without delay. Never blocks."""
    if not lines:
        return
    if batch_interval_sec <= 0:
        batch_interval_sec, batch_max_lines = DEFAULT_BATCH_INTERVAL_SEC, 1
    _Batcher.get(base_url, batch_interval_sec, batch_max_lines).add(lines)


def flush_all(timeout: float = 3.0) -> None:
    """Send what is still buffered, one try per URL (at shutdown)."""
    with _Batcher._lock:
        batchers = list(_Batcher._instances.values())
    for batcher in batchers:
        if not batcher.flush(timeout):
            log.warning(f"[VictoriaMetrics] {len(batcher._buffer)} line(s) not sent before the end")
