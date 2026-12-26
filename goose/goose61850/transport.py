# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import logging
import binascii
import queue
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple, Union

from open61850 import ethernet

from .codec import decode_goose_pdu, encode_goose_pdu
from .types import GooseFrame, GoosePDU

log = logging.getLogger(__name__)


GOOSE_ETHERTYPE = 0x88B8
_QUEUE_MAX = 50_000
_CAPTURE_TIMEOUT_S = 0.05
_CAPTURE_BUFFER_BYTES = 4 * 1024 * 1024


def nic_rx_stats(iface: str) -> Dict[str, int]:
    """Kernel RX counters (/sys/class/net/...): losses before the capture socket."""
    base = Path("/sys/class/net") / iface / "statistics"
    out: Dict[str, int] = {}
    for name in ("rx_missed_errors", "rx_dropped", "rx_errors", "rx_fifo_errors"):
        path = base / name
        if not path.is_file():
            continue
        try:
            out[name] = int(path.read_text().strip())
        except (OSError, ValueError):
            continue
    return out


def parse_ethernet_goose(raw: bytes) -> Optional[Tuple[str, str, int, Optional[int], int, bytes]]:
    """Parse a raw Ethernet frame into (dst, src, app_id, vlan_id, ethertype, apdu)."""
    frame = ethernet.parse_frame(raw, (GOOSE_ETHERTYPE,))
    if frame is None:
        return None
    return frame.dst_mac, frame.src_mac, frame.app_id, frame.vlan_id, frame.ethertype, frame.apdu


def _build_frame(
    dst_mac: str,
    src_mac: str,
    app_id: int,
    pdu: GoosePDU,
    vlan_id: Optional[int] = None,
    vlan_priority: Optional[int] = None,
) -> bytes:
    return ethernet.build_frame(
        dst_mac=dst_mac.lower(),
        src_mac=src_mac.lower(),
        ethertype=GOOSE_ETHERTYPE,
        app_id=app_id,
        apdu=encode_goose_pdu(pdu),
        vlan_id=vlan_id,
        vlan_priority=vlan_priority,
    )


class FrameSender:
    """Sends raw Ethernet frames through one AF_PACKET socket per interface, kept open (Linux, CAP_NET_RAW).

    Closing such a socket makes the kernel wait for every CPU (synchronize_net, several ms):
    opening one per frame delays a trip and each fast retransmission behind it.
    """

    def __init__(self) -> None:
        self._sockets: Dict[str, socket.socket] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _open(iface: str) -> socket.socket:
        family = getattr(socket, "AF_PACKET", None)
        if family is None:
            raise OSError("sending raw frames needs Linux (AF_PACKET)")
        sock = socket.socket(family, socket.SOCK_RAW)  # protocol 0: this socket receives nothing
        try:
            sock.bind((iface, 0))
        except OSError:
            sock.close()
            raise
        return sock

    def send(self, iface: str, frame: bytes) -> None:
        with self._lock:
            sock = self._sockets.get(iface)
            if sock is not None:
                try:
                    sock.send(frame)
                    return
                except OSError:  # the interface may have been created again: one more try, on a new socket
                    self._sockets.pop(iface).close()
            sock = self._open(iface)
            try:
                sock.send(frame)
            except OSError:
                sock.close()
                raise
            self._sockets[iface] = sock

    def close(self) -> None:
        with self._lock:
            for sock in self._sockets.values():
                sock.close()
            self._sockets.clear()


@dataclass
class GoosePublisher:
    """Publishes GOOSE frames on a network interface."""

    iface: str
    src_mac: str
    app_id: int
    vlan_id: Optional[int] = None
    vlan_priority: Optional[int] = None
    _sender: FrameSender = field(default_factory=FrameSender, repr=False, compare=False)

    def send(
        self,
        dst_mac: str,
        pdu: GoosePDU,
        count: int = 1,
        inter: float = 0.0,
    ) -> None:
        """Send one or more GOOSE frames, ``inter`` seconds apart."""
        raw = _build_frame(
            dst_mac=dst_mac,
            src_mac=self.src_mac,
            app_id=self.app_id,
            pdu=pdu,
            vlan_id=self.vlan_id,
            vlan_priority=self.vlan_priority,
        )
        for i in range(count):
            if i and inter > 0:
                time.sleep(inter)
            self._sender.send(self.iface, raw)

    def close(self) -> None:
        self._sender.close()


@dataclass(frozen=True)
class _RawPacket:
    ts_rx: float
    raw: bytes


class GooseSubscriber:
    """GOOSE subscriber: raw frames from the shared process bus capture, decoded on a worker."""

    def __init__(
        self,
        iface: str,
        app_id: Optional[int] = None,
        callback: Optional[Callable[[GooseFrame], None]] = None,
        debug: bool = False,
    ) -> None:
        self.iface = iface
        self.app_id = app_id
        self.callback = callback
        self.debug = debug
        self._queue: queue.SimpleQueue[Optional[_RawPacket]] = queue.SimpleQueue()
        self._drops = 0
        self._packets = 0
        self._handled = 0  # frames given to the callback
        self._handled_max = 0  # 0: no limit
        self._mux: Optional[object] = None

    def _worker_loop(self) -> None:
        """Decode the frames and call the callback, until the None that ends the run."""
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                self._handle_raw(item.ts_rx, item.raw)
            except Exception:  # one frame's failure must not end the capture
                log.exception("[goose] GOOSE callback")

    def _enqueue_raw(self, ts_rx: float, raw: bytes) -> None:
        self._packets += 1
        if self._queue.qsize() < _QUEUE_MAX:
            self._queue.put(_RawPacket(ts_rx=ts_rx, raw=raw))
        else:
            self._drops += 1

    def _handle_raw(self, ts_rx: float, raw: bytes) -> None:
        parsed = parse_ethernet_goose(raw)
        if parsed is None:
            return
        dst_mac, src_mac, app_id, vlan_id, ethertype, goose_payload = parsed
        if self.app_id is not None and app_id != self.app_id:
            return

        try:
            pdu = decode_goose_pdu(goose_payload)
        except Exception:
            pdu = None

        if self.debug and pdu is not None:
            log.info(
                f"[DEBUG] GOOSE {src_mac}→{dst_mac} app=0x{app_id:04x} "
                f"st={pdu.st_num} sq={pdu.sq_num}",
            )

        frame = GooseFrame(
            dst_mac=dst_mac,
            src_mac=src_mac,
            app_id=app_id,
            vlan_id=vlan_id,
            ethertype=ethertype,
            raw_payload=goose_payload,
            pdu=pdu,
            ts_rx=ts_rx,
        )
        if self._handled_max and self._handled >= self._handled_max:
            return
        self._handled += 1
        if self.callback:
            self.callback(frame)

    def stats(self) -> Dict[str, int]:
        return {
            "queue_size": int(self._queue.qsize()),
            "drops": int(self._drops),
            "packets": int(self._packets),
        }

    def _use_processbus_mux(self) -> bool:
        """Shared GOOSE and SV capture (one socket per interface)."""
        try:
            root = Path(__file__).resolve().parents[2]
            root_str = str(root)
            if root_str not in sys.path:
                sys.path.insert(0, root_str)
            from processbus_capture import ProcessbusCapture  # noqa: WPS433

            self._mux = ProcessbusCapture.get(self.iface)
            return True
        except Exception:
            return False

    def run_until(
        self,
        should_stop: Callable[[], bool],
        poll_s: float = 0.05,
    ) -> int:
        """Capture until should_stop() returns True (shared process bus capture)."""
        worker = threading.Thread(target=self._worker_loop, daemon=True, name="goose-subscriber-worker")
        worker.start()
        try:
            self._capture_until(should_stop, poll_s)
        finally:
            self._queue.put(None)  # after the frames received so far
            worker.join(timeout=2.0)
        return self._drops

    def _capture_until(self, should_stop: Callable[[], bool], poll_s: float) -> None:
        if self._use_processbus_mux():
            from processbus_capture import ProcessbusCapture  # noqa: WPS433

            unsubscribe = ProcessbusCapture.get(self.iface).subscribe_goose(self._enqueue_raw)
            try:
                while not should_stop():
                    time.sleep(poll_s)
            finally:
                unsubscribe()
            return

        log.warning(
            f"[goose] WARNING: direct capture on {self.iface} "
            f"(process bus capture unavailable), GOOSE only",
        )
        from open61850.capture import PacketCapture

        with PacketCapture(
            self.iface, (ethernet.ETHERTYPE_GOOSE,), buffer_bytes=_CAPTURE_BUFFER_BYTES, timeout=_CAPTURE_TIMEOUT_S
        ) as cap:
            while not should_stop():
                frame = cap.recv()
                if frame is not None:
                    self._enqueue_raw(frame.timestamp, frame.data)

    def start(
        self,
        count: int = 0,
        timeout: Optional[Union[int, float]] = None,
        stop_filter: Optional[Callable[..., bool]] = None,
    ) -> None:
        """Blocking capture (CLI), until ``count`` frames (0: no limit), ``timeout`` seconds or stop_filter.

        Prefer run_until() for long runs.
        """
        deadline: Optional[float] = None
        if timeout is not None:
            deadline = time.time() + float(timeout)
        self._handled = 0
        self._handled_max = count

        def should_stop() -> bool:
            if stop_filter is not None and stop_filter(None):
                return True
            if deadline is not None and time.time() >= deadline:
                return True
            if count > 0 and self._handled >= count:
                return True
            return False

        try:
            self.run_until(should_stop=should_stop)
        finally:
            self._handled_max = 0


def decode_hex_goose(hex_str: str) -> GoosePDU:
    """Decode a GOOSE APDU given as a hex string."""
    hex_str = hex_str.replace(" ", "").replace("\n", "")
    data = binascii.unhexlify(hex_str)
    return decode_goose_pdu(data)
