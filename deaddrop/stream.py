"""Reliable, ordered, flow-controlled byte stream over an unreliable sender.

Shared transport-reliability core owned by DeadDrop and used by Janus (and
available to other reference applications).
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
from typing import Any, Awaitable, Callable

FRAME_TYPES = frozenset({"syn", "synack", "data", "ack", "probe", "fin", "rst"})
SID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
MAX_SEQ = 2**31 - 1
MAX_WINDOW = 4096
MAX_CHUNK_BYTES = 8192


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _is_int(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def validate_frame(frame: dict[str, Any]) -> bool:
    if not isinstance(frame, dict):
        return False
    sid = frame.get("s")
    if not isinstance(sid, str) or not SID_RE.match(sid):
        return False
    ftype = frame.get("t")
    if ftype not in FRAME_TYPES:
        return False
    for key in ("seq", "ack", "wnd"):
        if key in frame and not _is_int(
            frame[key], 0, MAX_SEQ if key != "wnd" else MAX_WINDOW
        ):
            return False
    if ftype == "data":
        data = frame.get("d")
        if not isinstance(data, str) or not data or not B64URL_RE.match(data):
            return False
        try:
            raw = b64decode(data)
        except Exception:  # noqa: BLE001
            return False
        if not raw or len(raw) > MAX_CHUNK_BYTES:
            return False
    elif ftype == "rst":
        reason = frame.get("reason", "")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 200):
            return False
    return True


def frame_fresh(
    created_at: int | None,
    *,
    now: int | None = None,
    max_age: int = 300,
    max_future: int = 60,
) -> bool:
    if now is None:
        now = int(time.time())
    if not isinstance(created_at, (int, float)) or isinstance(created_at, bool):
        return False
    age = now - int(created_at)
    return -max_future <= age <= max_age

SendFrame = Callable[[dict[str, Any]], Awaitable[None]]
DataCallback = Callable[[bytes], None]
EofCallback = Callable[[], None]
CloseCallback = Callable[[str], None]


class StreamEndpoint:
    def __init__(
        self,
        sid: str,
        send_frame: SendFrame,
        on_data: DataCallback,
        on_eof: EofCallback,
        on_close: CloseCallback | None = None,
        *,
        chunk_size: int = 2048,
        window: int = 32,
        recv_window: int | None = None,
        retransmit_interval: float = 0.5,
        max_retransmit_interval: float = 5.0,
        linger_seconds: float = 2.0,
        ack_delay: float = 0.02,
        high_water_bytes: int = 64 * 1024,
        pending_bytes: Callable[[], int] | None = None,
    ):
        if not SID_RE.match(sid):
            raise ValueError("invalid session id")
        self.sid = sid
        self._send_frame = send_frame
        self.on_data = on_data
        self.on_eof = on_eof
        self.on_close = on_close

        self.chunk_size = max(1, min(int(chunk_size), MAX_CHUNK_BYTES))
        self.window = max(1, min(int(window), MAX_WINDOW))
        self.recv_window = max(1, min(int(recv_window or window), MAX_WINDOW))
        self.retransmit_interval = max(0.01, float(retransmit_interval))
        self.max_retransmit_interval = max(
            self.retransmit_interval, float(max_retransmit_interval)
        )
        self.ack_delay = max(0.0, float(ack_delay))
        self.linger_seconds = max(0.0, float(linger_seconds))
        self.high_water_bytes = max(1, int(high_water_bytes))
        self.low_water_bytes = max(1, self.high_water_bytes // 2)
        self._pending_bytes = pending_bytes

        self.next_seq = 0
        self.peer_ack = 0
        self.peer_wnd = self.window
        # seq -> {"kind": "data"|"fin", "data": b64? , "last_sent": float, "retries": int}
        self.send_buf: dict[int, dict[str, Any]] = {}
        self.expected_seq = 0
        self.recv_buf: dict[int, tuple[str, bytes | None]] = {}

        self.peer_fin = False
        self.local_fin_seq: int | None = None
        self.local_fin_acked = False
        self._eof_queued = False
        self.closed = False
        self.close_reason: str | None = None

        self._out_q: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._out_queued_bytes = 0
        self._backlog_event = asyncio.Event()
        self._wake = asyncio.Event()
        self._ack_event = asyncio.Event()
        self._close_event = asyncio.Event()
        self._recv_paused = False
        self._finishing = False
        self._tasks: list[asyncio.Task] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._tasks:
            return
        self._tasks = [
            asyncio.create_task(self._sender_loop(), name=f"janus-send-{self.sid}"),
            asyncio.create_task(self._ack_loop(), name=f"janus-ack-{self.sid}"),
            asyncio.create_task(
                self._retransmit_loop(), name=f"janus-retx-{self.sid}"
            ),
        ]

    async def wait_closed(self) -> None:
        await self._close_event.wait()

    def close_now(self, reason: str = "closed") -> None:
        self._finish(reason)

    # ------------------------------------------------------------------
    # Local API
    # ------------------------------------------------------------------

    def send_data(self, data: bytes) -> None:
        if self.closed:
            raise RuntimeError("stream is closed")
        if self._eof_queued or self.local_fin_seq is not None:
            raise RuntimeError("stream write side is closed")
        if not isinstance(data, (bytes, bytearray)) or not data:
            return
        chunk = bytes(data)
        self._out_queued_bytes += len(chunk)
        self._out_q.put_nowait(chunk)

    def send_eof(self) -> None:
        if self.closed or self._eof_queued or self.local_fin_seq is not None:
            return
        self._eof_queued = True
        self._out_q.put_nowait(None)

    async def wait_backlog_below(self, limit_bytes: int) -> None:
        """Wait until locally queued (not yet chunked) data is below limit."""
        while (
            not self.closed
            and self._out_queued_bytes > 0
            and self._out_queued_bytes >= limit_bytes
        ):
            self._backlog_event.clear()
            try:
                await asyncio.wait_for(self._backlog_event.wait(), timeout=0.5)
            except asyncio.TimeoutError:
                continue

    def abort(self, reason: str = "aborted") -> None:
        if self.closed:
            return
        try:
            asyncio.get_running_loop().create_task(self._send_rst(reason))
        except RuntimeError:
            pass
        self._finish(f"aborted:{reason}"[:120])

    # ------------------------------------------------------------------
    # Inbound frames (called by the transport/session dispatcher)
    # ------------------------------------------------------------------

    def feed(self, frame: dict[str, Any]) -> None:
        if self.closed or not validate_frame(frame):
            return
        if frame.get("s") != self.sid:
            return
        ftype = frame["t"]

        ack = frame.get("ack")
        if isinstance(ack, int) and not isinstance(ack, bool) and ack > self.peer_ack:
            self.peer_ack = ack
            for seq in [s for s in self.send_buf if s < ack]:
                del self.send_buf[seq]
            if self.local_fin_seq is not None and ack > self.local_fin_seq:
                self.local_fin_acked = True
            self._wake.set()
            self._maybe_finish()
            if self.closed:
                return

        wnd = frame.get("wnd")
        if isinstance(wnd, int) and not isinstance(wnd, bool):
            new_wnd = max(0, min(wnd, MAX_WINDOW))
            if new_wnd != self.peer_wnd:
                self.peer_wnd = new_wnd
                self._wake.set()

        if ftype == "rst":
            self._finish("reset")
            return
        if ftype == "probe":
            # Peer is stalled on its view of our receive window; re-send it.
            self._schedule_ack()
            return
        if ftype not in ("data", "fin"):
            return

        seq = frame.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return
        if seq < self.expected_seq:
            # Duplicate/old frame; re-ack so the sender can advance.
            self._schedule_ack()
            return
        if seq >= self.expected_seq + self.recv_window:
            # Beyond advertised receive window; sender will retransmit.
            return
        if seq in self.recv_buf:
            self._schedule_ack()
            return
        if ftype == "data":
            try:
                raw = b64decode(frame["d"])
            except Exception:  # noqa: BLE001
                return
            self.recv_buf[seq] = ("data", raw)
        else:
            self.recv_buf[seq] = ("fin", None)
        self._drain_recv()

    def notify_read_ready(self) -> None:
        """Application drained some pending bytes; possibly reopen window."""
        if self.closed:
            return
        if self._recv_paused and self._pending_bytes is not None:
            if self._pending_bytes() <= self.low_water_bytes:
                self._recv_paused = False
                self._schedule_ack()

    # ------------------------------------------------------------------
    # Internal receive path
    # ------------------------------------------------------------------

    def _advertised_window(self) -> int:
        if self.closed or self._recv_paused:
            return 0
        return max(0, min(self.window, self.recv_window - len(self.recv_buf)))

    def _update_recv_pause(self) -> None:
        if self._pending_bytes is None:
            return
        pending = self._pending_bytes()
        if not self._recv_paused and pending >= self.high_water_bytes:
            self._recv_paused = True
        elif self._recv_paused and pending <= self.low_water_bytes:
            self._recv_paused = False

    def _drain_recv(self) -> None:
        progressed = False
        while self.expected_seq in self.recv_buf:
            kind, data = self.recv_buf.pop(self.expected_seq)
            self.expected_seq += 1
            progressed = True
            if kind == "data":
                try:
                    self.on_data(data or b"")
                except Exception:  # noqa: BLE001
                    # Never silently drop bytes: abort the whole stream.
                    self.abort("app-data-error")
                    return
                self._update_recv_pause()
            else:
                if not self.peer_fin:
                    self.peer_fin = True
                    try:
                        self.on_eof()
                    except Exception:  # noqa: BLE001
                        self.abort("app-eof-error")
                        return
                self._update_recv_pause()
                self._schedule_ack()
                self._maybe_finish()
                return
        if progressed:
            self._schedule_ack()
        self._maybe_finish()

    def _schedule_ack(self) -> None:
        if not self.closed:
            self._ack_event.set()

    def _ack_frame(self) -> dict[str, Any]:
        return {
            "s": self.sid,
            "t": "ack",
            "seq": self.next_seq,
            "ack": self.expected_seq,
            "wnd": self._advertised_window(),
        }

    def _maybe_finish(self) -> None:
        if self.closed or self._finishing:
            return
        if self.peer_fin and self.local_fin_acked and not self.send_buf:
            self._finishing = True
            asyncio.create_task(self._finish_after_linger())

    async def _finish_after_linger(self) -> None:
        """Acknowledge the peer's FIN, linger briefly, then close.

        The final ACK may be lost like any other frame; lingering keeps the
        endpoint alive long enough to re-ACK a retransmitted FIN (and the
        periodic ACK loop also responds to duplicate FIN frames) instead of
        leaving the peer retransmitting into a closed endpoint forever.
        """
        try:
            await self._safe_send(self._ack_frame())
            if self.linger_seconds > 0:
                half = self.linger_seconds / 2.0
                await asyncio.sleep(half)
                if not self.closed:
                    await self._safe_send(self._ack_frame())
                await asyncio.sleep(half)
            if not self.closed:
                self._finish("eof")
        except asyncio.CancelledError:
            raise

    # ------------------------------------------------------------------
    # Internal send path
    # ------------------------------------------------------------------

    async def _safe_send(self, frame: dict[str, Any]) -> None:
        if self.closed and frame.get("t") != "rst":
            return
        try:
            await self._send_frame(frame)
        except Exception:  # noqa: BLE001 - retransmission handles loss
            pass

    async def _build_and_send(self, seq: int) -> None:
        entry = self.send_buf.get(seq)
        if entry is None:
            return
        frame: dict[str, Any] = {
            "s": self.sid,
            "t": entry["kind"],
            "seq": seq,
            "ack": self.expected_seq,
            "wnd": self._advertised_window(),
        }
        if entry["kind"] == "data":
            frame["d"] = entry["data"]
        entry["last_sent"] = time.monotonic()
        await self._safe_send(frame)

    async def _wait_for_send_slot(self) -> None:
        last_probe = 0.0
        while not self.closed and (
            self.peer_wnd <= 0 or len(self.send_buf) >= self.peer_wnd
        ):
            now = time.monotonic()
            # A zero peer window can be caused by a lost window-reopen ACK.
            # Probe periodically; the peer answers any probe with its current
            # ack/window, breaking the stall.
            if self.peer_wnd <= 0 and now - last_probe >= self.retransmit_interval:
                last_probe = now
                await self._safe_send(
                    {
                        "s": self.sid,
                        "t": "probe",
                        "seq": self.next_seq,
                        "ack": self.expected_seq,
                        "wnd": self._advertised_window(),
                    }
                )
            self._wake.clear()
            try:
                await asyncio.wait_for(
                    self._wake.wait(), timeout=min(0.5, self.retransmit_interval)
                )
            except asyncio.TimeoutError:
                continue

    async def _sender_loop(self) -> None:
        try:
            while not self.closed:
                item = await self._out_q.get()
                if item is None:
                    break
                self._out_queued_bytes = max(0, self._out_queued_bytes - len(item))
                self._backlog_event.set()
                for offset in range(0, len(item), self.chunk_size):
                    chunk = item[offset : offset + self.chunk_size]
                    await self._wait_for_send_slot()
                    if self.closed:
                        return
                    seq = self.next_seq
                    self.next_seq += 1
                    self.send_buf[seq] = {
                        "kind": "data",
                        "data": b64encode(chunk),
                        "last_sent": 0.0,
                        "retries": 0,
                    }
                    await self._build_and_send(seq)
            if self.closed:
                return
            # All queued data has been sent; send FIN (consumes one seq).
            await self._wait_for_send_slot()
            if self.closed:
                return
            seq = self.next_seq
            self.next_seq += 1
            self.local_fin_seq = seq
            self.send_buf[seq] = {
                "kind": "fin",
                "data": None,
                "last_sent": 0.0,
                "retries": 0,
            }
            await self._build_and_send(seq)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            self._finish("send-error")

    async def _ack_loop(self) -> None:
        try:
            while not self.closed:
                await self._ack_event.wait()
                self._ack_event.clear()
                if self.closed:
                    break
                if self.ack_delay:
                    await asyncio.sleep(self.ack_delay)
                if self.closed:
                    break
                await self._safe_send(
                    {
                        "s": self.sid,
                        "t": "ack",
                        "seq": self.next_seq,
                        "ack": self.expected_seq,
                        "wnd": self._advertised_window(),
                    }
                )
        except asyncio.CancelledError:
            raise

    async def _retransmit_loop(self) -> None:
        try:
            while not self.closed:
                await asyncio.sleep(min(0.25, max(0.02, self.retransmit_interval / 2)))
                if self.closed:
                    break
                now = time.monotonic()
                for seq, entry in list(self.send_buf.items()):
                    if self.closed:
                        break
                    interval = min(
                        self.max_retransmit_interval,
                        self.retransmit_interval * (2 ** min(entry["retries"], 5)),
                    )
                    if now - entry["last_sent"] >= interval:
                        entry["retries"] += 1
                        await self._build_and_send(seq)
        except asyncio.CancelledError:
            raise

    async def _send_rst(self, reason: str) -> None:
        try:
            await self._send_frame(
                {"s": self.sid, "t": "rst", "reason": reason[:200]}
            )
        except Exception:  # noqa: BLE001
            pass

    def _finish(self, reason: str) -> None:
        if self.closed:
            return
        self.closed = True
        self.close_reason = reason
        self._backlog_event.set()
        self._wake.set()
        self._ack_event.set()
        self._close_event.set()
        for task in self._tasks:
            if not task.done():
                task.cancel()
        self._tasks = []
        if self.on_close is not None:
            try:
                self.on_close(reason)
            except Exception:  # noqa: BLE001
                pass
