# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""One process bus capture per interface, shared by GOOSE and SV consumers.

Frames are read with open61850.capture (an AF_PACKET TPACKET_V3 ring, stdlib
only, Linux). The kernel filter keeps GOOSE, SV or both, following the
active subscribers.
"""
from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
import sys

log = logging.getLogger(__name__)

GOOSE_ETHERTYPE = 0x88B8
SV_ETHERTYPE = 0x88BA

CAPTURE_TIMEOUT_S = 0.05
CAPTURE_BUFFER_BYTES = 4 * 1024 * 1024
SV_QUEUE_MAX = 20_000
GOOSE_QUEUE_MAX = 20_000
# Kernel counters are read once per this many seconds of traffic (a system call each time).
KERNEL_STATS_INTERVAL_S = 0.5

GooseHandler = Callable[[float, bytes], None]
SvHandler = Callable[[object, bytes, float], None]


def frame_ethertype(frame: bytes) -> Optional[int]:
    """The real ethertype (after an 0x8100 VLAN tag, if any)."""
    if len(frame) < 14:
        return None
    eth_type = (frame[12] << 8) | frame[13]
    if eth_type == 0x8100:
        if len(frame) < 18:
            return None
        return (frame[16] << 8) | frame[17]
    return eth_type


def ethertypes_for_modes(*, goose: bool, sv: bool) -> Tuple[Tuple[int, ...], str]:
    """(ethertypes of the kernel filter, label) for the active subscribers.

    The filter is recomputed on every subscribe and unsubscribe and checked on
    every pass of the capture loop, so it lets SV through exactly while an SV
    subscriber is active. With GOOSE only, the SV frames (thousands per
    second on a process bus) stay in the kernel.
    """
    if goose and sv:
        return (GOOSE_ETHERTYPE, SV_ETHERTYPE), "goose+sv"
    if sv:
        return (SV_ETHERTYPE,), "sv"
    return (GOOSE_ETHERTYPE,), "goose" if goose else "idle"


class _Capture:
    """The capture socket as the loop uses it."""

    def __init__(self, iface: str) -> None:
        from open61850.capture import PacketCapture

        # On lo every frame also shows up as outgoing; drop that copy.
        self._cap = PacketCapture(iface, buffer_bytes=CAPTURE_BUFFER_BYTES, timeout=CAPTURE_TIMEOUT_S, outgoing=iface != "lo")

    def set_modes(self, goose: bool, sv: bool) -> str:
        ethertypes, mode = ethertypes_for_modes(goose=goose, sv=sv)
        self._cap.set_ethertypes(ethertypes)
        return f"{mode} (ethertypes {', '.join(f'0x{e:04x}' for e in ethertypes)})"

    def next(self) -> Optional[Tuple[float, bytes]]:
        frame = self._cap.recv()
        return None if frame is None else (frame.timestamp, frame.data)

    def stats(self) -> Tuple[int, int]:
        return tuple(self._cap.stats())  # type: ignore[return-value]

    def close(self) -> None:
        self._cap.close()


@dataclass
class ProcessbusCaptureStats:
    packets: int = 0
    goose_packets: int = 0
    sv_packets: int = 0
    sv_queue_drops: int = 0
    goose_queue_drops: int = 0
    loop_errors: int = 0
    last_error: Optional[str] = None
    bpf_mode: str = "idle"
    kernel_recv: int = 0
    kernel_drop: int = 0


@dataclass
class _SvSubscription:
    handler: SvHandler


class ProcessbusCapture:
    """One capture per interface; the kernel filter follows the active subscribers."""

    _instances: Dict[str, ProcessbusCapture] = {}
    _instances_lock = threading.Lock()

    @classmethod
    def get(cls, iface: str) -> ProcessbusCapture:
        with cls._instances_lock:
            if iface not in cls._instances:
                cls._instances[iface] = ProcessbusCapture(iface)
            return cls._instances[iface]

    def __init__(self, iface: str) -> None:
        self.iface = iface
        self._lock = threading.Lock()
        self._goose_handlers: Dict[int, GooseHandler] = {}
        self._goose_next_id = 0
        self._sv_sub: Optional[_SvSubscription] = None
        self._thread: Optional[threading.Thread] = None
        self._sv_worker: Optional[threading.Thread] = None
        self._goose_worker: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._stats = ProcessbusCaptureStats()
        self._stats_lock = threading.Lock()
        self._cap: Optional[object] = None
        self._bpf_generation = 0
        self._applied_bpf_gen = -1
        # SimpleQueue: a tenth of the cost of queue.Queue per frame. Its size is bounded by the capture thread.
        self._sv_queue: queue.SimpleQueue[Tuple[bytes, float]] = queue.SimpleQueue()
        self._goose_queue: queue.SimpleQueue[Tuple[bytes, float]] = queue.SimpleQueue()
        self._goose_ring: Optional[object] = None

    def enable_goose_ring(self, window_s: float = 4.0) -> None:
        gl_dir = str(Path(__file__).resolve().parent / "goose_listener")
        if gl_dir not in sys.path:
            sys.path.insert(0, gl_dir)
        from goose_ring_pcap import GooseRingBuffer

        with self._lock:
            if self._goose_ring is None:
                self._goose_ring = GooseRingBuffer(window_s)
            else:
                self._goose_ring.set_window(window_s)

    def disable_goose_ring(self) -> None:
        with self._lock:
            self._goose_ring = None

    def snapshot_goose_ring(self) -> List[Tuple[float, bytes]]:
        with self._lock:
            ring = self._goose_ring
        if ring is None:
            return []
        return ring.snapshot()

    def goose_ring_stats(self) -> Dict[str, object]:
        with self._lock:
            ring = self._goose_ring
        if ring is None:
            return {"enabled": False}
        s = ring.stats()
        s["enabled"] = True
        return s

    def stats(self) -> Dict[str, object]:
        """Counters updated by the capture thread, their only writer (no cap.stats() call here)."""
        with self._stats_lock:
            s = self._stats
            with self._lock:
                goose_n = len(self._goose_handlers)
                sv_on = self._sv_sub is not None
                running = self._thread is not None and self._thread.is_alive() and not self._stop.is_set()
            return {
                "processbus_goose": True,
                "iface": self.iface,
                "running": running,
                "goose_subscribers": goose_n,
                "sv_active": sv_on,
                "bpf_mode": s.bpf_mode,
                "packets": s.packets,
                "goose_packets": s.goose_packets,
                "sv_packets": s.sv_packets,
                "sv_queue_size": int(self._sv_queue.qsize()),
                "sv_queue_drops": s.sv_queue_drops,
                "goose_queue_size": int(self._goose_queue.qsize()),
                "goose_queue_drops": s.goose_queue_drops,
                "kernel_recv": s.kernel_recv,
                "kernel_drop": s.kernel_drop,
                "loop_errors": s.loop_errors,
                "last_error": s.last_error,
            }

    def subscribe_goose(self, handler: GooseHandler) -> Callable[[], None]:
        with self._lock:
            sub_id = self._goose_next_id
            self._goose_next_id += 1
            self._goose_handlers[sub_id] = handler
            self._bpf_generation += 1
            self._ensure_thread_locked()
            self._ensure_goose_worker_locked()
            cap = self._cap
        self._flush_bpf(cap)
        return lambda: self._unsubscribe_goose(sub_id)

    def subscribe_sv(self, handler: SvHandler) -> Callable[[], None]:
        with self._lock:
            if self._sv_sub is not None:
                raise RuntimeError("An SV capture is already active on this interface.")
            self._sv_sub = _SvSubscription(handler=handler)
            self._bpf_generation += 1
            self._ensure_thread_locked()
            self._ensure_sv_worker_locked()
            cap = self._cap
        self._flush_bpf(cap)
        return self._unsubscribe_sv

    def _unsubscribe_goose(self, sub_id: int) -> None:
        with self._lock:
            self._goose_handlers.pop(sub_id, None)
            if self._has_consumers_locked():
                self._bpf_generation += 1
            cap = self._cap
            self._maybe_stop_locked()
        self._flush_bpf(cap)

    def _unsubscribe_sv(self) -> None:
        with self._lock:
            self._sv_sub = None
            if self._has_consumers_locked():
                self._bpf_generation += 1
            cap = self._cap
            self._maybe_stop_locked()
        self._flush_bpf(cap)

    def _has_consumers_locked(self) -> bool:
        return bool(self._goose_handlers) or self._sv_sub is not None

    def _modes_locked(self) -> Tuple[bool, bool]:
        return bool(self._goose_handlers), self._sv_sub is not None

    def _ensure_thread_locked(self) -> None:
        """A capture thread that will go on: one already told to stop does not count.

        Each thread has its own stop event. The one of the previous subscribers can take
        CAPTURE_TIMEOUT_S to end; it closes its own socket and leaves the new one alone.
        """
        if self._thread is not None and self._thread.is_alive() and not self._stop.is_set():
            return
        self._stop = threading.Event()
        self._cap = None  # the previous thread closes it
        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(self._stop,),
            daemon=True,
            name=f"processbus-capture-{self.iface}",
        )
        self._thread.start()

    def _ensure_sv_worker_locked(self) -> None:
        if self._sv_worker is None:
            self._sv_worker = threading.Thread(
                target=self._sv_worker_loop,
                daemon=True,
                name=f"processbus-sv-worker-{self.iface}",
            )
            self._sv_worker.start()

    def _ensure_goose_worker_locked(self) -> None:
        if self._goose_worker is None:
            self._goose_worker = threading.Thread(
                target=self._goose_worker_loop,
                daemon=True,
                name=f"processbus-goose-worker-{self.iface}",
            )
            self._goose_worker.start()

    def _maybe_stop_locked(self) -> None:
        if self._has_consumers_locked():
            return
        self._stop.set()

    def _poll_kernel_stats(self, cap: _Capture) -> None:
        try:
            recv, drop = cap.stats()
        except Exception:
            return
        with self._stats_lock:
            self._stats.kernel_recv = int(recv)
            self._stats.kernel_drop = int(drop)

    def _flush_bpf(self, cap: Optional[object]) -> None:
        if cap is not None:
            self._apply_bpf_if_needed(cap)

    def _apply_bpf_if_needed(self, cap: object) -> None:
        if self._bpf_generation == self._applied_bpf_gen:
            return  # the case of every frame but a few: no lock
        with self._lock:
            gen = self._bpf_generation
            if gen == self._applied_bpf_gen or cap is not self._cap:
                return
            goose, sv = self._modes_locked()
        try:
            label = cap.set_modes(goose, sv)  # type: ignore[attr-defined]
        except Exception as exc:
            with self._stats_lock:
                self._stats.loop_errors += 1
                self._stats.last_error = f"setfilter: {exc}"
            log.error(f"[processbus] filter {self.iface}: {exc}")
            return
        with self._lock:
            if cap is not self._cap:
                return  # replaced meanwhile by the socket of a new capture thread
            self._applied_bpf_gen = gen
        with self._stats_lock:
            self._stats.bpf_mode = ethertypes_for_modes(goose=goose, sv=sv)[1]
        log.info(f"[processbus] filter {self.iface} -> {label}")

    def _goose_worker_loop(self) -> None:
        """GOOSE ring buffer and handlers, off the capture thread (so SV is never held up)."""
        while True:
            raw, ts_rx = self._goose_queue.get()
            with self._lock:
                handlers = list(self._goose_handlers.values())
                ring = self._goose_ring
            if ring is not None:
                try:
                    ring.add(ts_rx, raw)
                except Exception:
                    log.exception("[processbus] GOOSE ring buffer")
            for handler in handlers:
                try:
                    handler(ts_rx, raw)
                except Exception:
                    log.exception("[processbus] GOOSE handler")

    def _sv_worker_loop(self) -> None:
        while True:
            raw, ts_rx = self._sv_queue.get()
            sv = self._sv_sub
            if sv is None:
                continue
            try:
                sv.handler(None, raw, ts_rx)
            except Exception:
                log.exception("[processbus] SV handler")

    def _open_capture(self, stop: threading.Event) -> Optional[_Capture]:
        """The capture socket, or None when it cannot be opened (the error is in the stats)."""
        try:
            cap = _Capture(self.iface)
        except Exception as exc:
            with self._stats_lock:
                self._stats.loop_errors += 1
                self._stats.last_error = f"capture: {exc}"
            return None
        with self._lock:
            if stop.is_set():
                cap.close()
                return None
            self._cap = cap
            self._applied_bpf_gen = -1
        self._apply_bpf_if_needed(cap)
        with self._stats_lock:
            self._stats.last_error = None
        log.info(f"[processbus] capture {self.iface}")
        return cap

    def _close_capture(self, cap: _Capture) -> None:
        with self._lock:
            if self._cap is cap:
                self._cap = None
        cap.close()

    def _capture_loop(self, stop: threading.Event) -> None:
        """Read the frames and hand them to the workers; ~16,800 per second on a process bus.

        Nothing here takes a lock per frame: this thread is the only writer of the packet
        counters, and the subscriber is read once (a reference, atomic).
        """
        stats = self._stats
        goose_put, goose_size = self._goose_queue.put, self._goose_queue.qsize
        sv_put, sv_size = self._sv_queue.put, self._sv_queue.qsize
        cap: Optional[_Capture] = None
        kernel_stats_at = 0.0
        while True:
            if cap is None:
                if stop.is_set():
                    return
                cap = self._open_capture(stop)
                if cap is None:
                    stop.wait(1.0)
                    continue

            self._apply_bpf_if_needed(cap)
            try:
                got = cap.next()
            except Exception as exc:
                with self._stats_lock:
                    stats.loop_errors += 1
                    stats.last_error = str(exc)
                self._close_capture(cap)
                cap = None
                stop.wait(0.2)
                continue
            if stop.is_set():
                break  # the socket of a new thread may deliver this frame too
            if got is None:
                self._poll_kernel_stats(cap)
                continue

            ts_rx, raw = got
            stats.packets += 1
            if abs(ts_rx - kernel_stats_at) >= KERNEL_STATS_INTERVAL_S:
                kernel_stats_at = ts_rx
                self._poll_kernel_stats(cap)
            etype = frame_ethertype(raw)
            if etype == GOOSE_ETHERTYPE:
                stats.goose_packets += 1
                if goose_size() < GOOSE_QUEUE_MAX:
                    goose_put((raw, ts_rx))
                else:
                    stats.goose_queue_drops += 1
            elif etype == SV_ETHERTYPE and self._sv_sub is not None:
                stats.sv_packets += 1
                if sv_size() < SV_QUEUE_MAX:
                    sv_put((raw, ts_rx))
                else:
                    stats.sv_queue_drops += 1

        self._close_capture(cap)
