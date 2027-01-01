"""Shared Nostr relay transport core used by DeadDrop, Hermes/Mercury and Janus.

Maintains one persistent WebSocket per configured relay with:

* subscription (``REQ``) to a caller-provided filter,
* fan-out publishing with bounded per-relay outboxes (retransmission/replay is
  the caller's responsibility where needed),
* cross-relay event-id deduplication before invoking ``on_event``,
* optional author pinning + signature verification,
* relay quarantine with expiring backoff (shared :class:`RelayHealth`),
* optional ``publish(wait_ok_timeout=...)`` that collects OK responses and
  returns confirmed / rejected / unconfirmed per relay.

The transport is transport-only: message envelopes, encryption and
application correlation stay in the calling packages.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable

import websockets
from nostr.event import Event

from .nostr_verify import verify_event
from .storage import RelayHealth

BAD_NOTICE_WORDS = (
    "rate limit",
    "too many",
    "banned",
    "restricted",
    "auth required",
    "payment required",
    "blocked",
)
REL_FAILURE_THRESHOLD = 3
MAX_OUTBOX = 1024
EVENT_ID_CACHE = 20000
FRAME_KIND = 1

OnEvent = Callable[[dict[str, Any]], Awaitable[None] | None]
SubscribeFilter = dict[str, Any] | Callable[[], dict[str, Any]] | None


def event_payload(event: Event) -> list:
    return [
        "EVENT",
        {
            "id": event.id,
            "pubkey": event.public_key,
            "created_at": event.created_at,
            "kind": event.kind,
            "tags": event.tags,
            "content": event.content,
            "sig": event.signature,
        },
    ]


def notice_is_bad(notice: str) -> bool:
    lowered = (notice or "").lower()
    return any(word in lowered for word in BAD_NOTICE_WORDS)


class RelayLink:
    """Persistent websocket worker for one relay."""

    def __init__(self, pool: "RelayPool", url: str):
        self.pool = pool
        self.url = url
        self.health = pool.health
        self.outbox: asyncio.Queue[list | None] = asyncio.Queue(maxsize=MAX_OUTBOX)
        slug = url.rsplit("/", 1)[-1].replace(".", "-").replace(":", "-")
        self.sub_id = f"{pool.name}-{slug}"
        self.task: asyncio.Task | None = None
        self.ws = None
        self.stopping = False
        self.failures = 0
        self.ready_event = asyncio.Event()

    def start(self) -> None:
        if self.task is None:
            self.task = asyncio.create_task(self.run(), name=f"relay-{self.url}")

    def enqueue(self, payload: list) -> bool:
        if self.stopping:
            return False
        try:
            self.outbox.put_nowait(payload)
            return True
        except asyncio.QueueFull:
            # Slow relay: drop the oldest pending frame; callers that need
            # reliability (Janus) retransmit unacknowledged frames anyway.
            try:
                self.outbox.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                self.outbox.put_nowait(payload)
                return True
            except asyncio.QueueFull:
                return False

    async def stop(self) -> None:
        self.stopping = True
        try:
            self.outbox.put_nowait(None)
        except asyncio.QueueFull:
            pass
        if self.task is not None:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self.task = None
        if self.ws is not None:
            try:
                await self.ws.close()
            except Exception:  # noqa: BLE001
                pass
            self.ws = None
        self.ready_event.clear()

    async def run(self) -> None:
        backoff = 1.0
        while not self.stopping:
            if self.health.is_bad(self.url):
                wait = max(0.5, min(30.0, self.health.seconds_until_retry(self.url)))
                self.pool.debug(f"Relay {self.url} quarantined; retry in {wait:.1f}s")
                await asyncio.sleep(wait)
                continue
            try:
                async with websockets.connect(
                    self.url,
                    open_timeout=10,
                    close_timeout=2,
                    ping_interval=20,
                    ping_timeout=20,
                    max_size=2**22,
                ) as ws:
                    self.ws = ws
                    self.failures = 0
                    self.health.mark_good(self.url)
                    self.pool.debug(f"Connected to {self.url}")
                    flt = self.pool.build_filter()
                    if flt is not None:
                        req = ["REQ", self.sub_id, flt]
                        await ws.send(json.dumps(req))
                    self.ready_event.set()
                    tasks = [
                        asyncio.create_task(self._reader(ws)),
                        asyncio.create_task(self._writer(ws)),
                    ]
                    done, pending = await asyncio.wait(
                        tasks, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in pending:
                        task.cancel()
                    results = await asyncio.gather(*tasks, return_exceptions=True)
                    for result in results:
                        if isinstance(result, Exception) and not isinstance(
                            result, asyncio.CancelledError
                        ):
                            raise result
                    if self.stopping:
                        break
                    raise ConnectionError("relay connection closed")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.failures += 1
                self.pool.debug(f"Relay {self.url} error: {exc}")
                if self.failures >= REL_FAILURE_THRESHOLD:
                    self.health.mark_bad(self.url, str(exc)[:120])
                    self.failures = 0
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2)
            finally:
                self.ws = None
                self.ready_event.clear()

    async def _reader(self, ws) -> None:
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(msg, list) or not msg:
                continue
            kind = msg[0]
            if (
                kind == "EVENT"
                and len(msg) >= 3
                and msg[1] == self.sub_id
                and isinstance(msg[2], dict)
            ):
                await self.pool._handle_event(msg[2], self.url)
            elif kind == "OK" and len(msg) >= 3:
                self.pool._handle_ok(self.url, msg)
            elif kind == "NOTICE" and len(msg) >= 2:
                notice = str(msg[1])
                self.pool.debug(f"NOTICE from {self.url}: {notice[:120]}")
                if notice_is_bad(notice):
                    self.health.mark_bad(self.url, f"Notice: {notice[:100]}")
                    raise ConnectionError(f"relay notice: {notice[:80]}")

    async def _writer(self, ws) -> None:
        while True:
            payload = await self.outbox.get()
            if payload is None:
                return
            await ws.send(json.dumps(payload))


class RelayPool:
    def __init__(
        self,
        relays: list[str],
        *,
        on_event: OnEvent | None = None,
        subscribe_filter: SubscribeFilter = None,
        require_author: str | None = None,
        verify_events: bool = True,
        debug: bool = False,
        name: str = "deaddrop",
        health: RelayHealth | None = None,
        quarantine_seconds: int = 900,
        max_quarantine_seconds: int = 3600,
    ):
        if not relays:
            raise ValueError("at least one relay is required")
        self.base_relays = list(relays)
        self.on_event = on_event
        self.subscribe_filter = subscribe_filter
        self.require_author = require_author
        self.verify_events = bool(verify_events)
        self.debug_enabled = bool(debug)
        self.name = name
        self.health = health or RelayHealth(
            self.base_relays,
            {},
            quarantine_seconds=quarantine_seconds,
            max_quarantine_seconds=max_quarantine_seconds,
        )
        self._links: dict[str, RelayLink] = {}
        self._seen_ids: OrderedDict[str, None] = OrderedDict()
        self._pending: dict[str, dict[str, Any]] = {}
        self._started = False
        self._callback_two_args = self._accepts_source(on_event)

    @staticmethod
    def _accepts_source(fn: OnEvent | None) -> bool:
        if fn is None:
            return False
        try:
            params = [
                p
                for p in inspect.signature(fn).parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            return len(params) >= 2
        except (TypeError, ValueError):
            return False

    def debug(self, msg: str) -> None:
        if self.debug_enabled:
            import sys

            print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)

    def build_filter(self) -> dict[str, Any] | None:
        if self.subscribe_filter is None:
            return None
        if callable(self.subscribe_filter):
            return self.subscribe_filter()
        return dict(self.subscribe_filter)

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        for url in self.base_relays:
            link = RelayLink(self, url)
            self._links[url] = link
            link.start()

    async def stop(self) -> None:
        self._started = False
        for pending in list(self._pending.values()):
            pending["event"].set()
        self._pending.clear()
        links = list(self._links.values())
        self._links.clear()
        await asyncio.gather(*(link.stop() for link in links), return_exceptions=True)

    async def wait_ready(self, timeout: float = 5.0, min_links: int = 1) -> bool:
        """Wait until at least ``min_links`` relays have an active subscription."""
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            ready = sum(1 for link in self._links.values() if link.ready_event.is_set())
            if ready >= min_links:
                return True
            await asyncio.sleep(0.02)
        return False

    async def publish(
        self, event: Event, *, wait_ok_timeout: float = 0.0
    ) -> dict[str, list[str]]:
        """Queue ``event`` for every relay link.

        With ``wait_ok_timeout <= 0`` this returns immediately with a
        ``queued`` list. With a positive timeout it waits for relay OK
        responses and classifies each relay as confirmed/rejected/unconfirmed.
        """
        payload = event_payload(event)
        links = list(self._links.values())
        if wait_ok_timeout and wait_ok_timeout > 0:
            pending = {
                "results": {},
                "expected": len(links),
                "event": asyncio.Event(),
            }
            self._pending[event.id] = pending
            for link in links:
                link.enqueue(payload)
            if links:
                try:
                    await asyncio.wait_for(
                        pending["event"].wait(), timeout=wait_ok_timeout
                    )
                except asyncio.TimeoutError:
                    pass
            results = pending["results"]
            self._pending.pop(event.id, None)
            summary: dict[str, list[str]] = {
                "confirmed": [],
                "rejected": [],
                "unconfirmed": [],
                "failed": [],
            }
            for link in links:
                state = results.get(link.url)
                if state == "confirmed":
                    summary["confirmed"].append(link.url)
                elif state == "rejected":
                    summary["rejected"].append(link.url)
                else:
                    summary["unconfirmed"].append(link.url)
            return summary
        queued: list[str] = []
        failed: list[str] = []
        for link in links:
            (queued if link.enqueue(payload) else failed).append(link.url)
        return {
            "queued": queued,
            "confirmed": [],
            "rejected": [],
            "unconfirmed": [],
            "failed": failed,
        }

    def _handle_ok(self, url: str, msg: list) -> None:
        if len(msg) < 3:
            return
        event_id = msg[1]
        accepted = bool(msg[2])
        reason = str(msg[3]) if len(msg) > 3 else ""
        if not accepted:
            self.debug(f"Relay {url} rejected event: {reason[:120]}")
            lowered = reason.lower()
            if any(word in lowered for word in BAD_NOTICE_WORDS):
                self.health.mark_bad(url, f"Rejected: {reason}"[:120])
        pending = self._pending.get(event_id)
        if pending is not None:
            pending["results"][url] = "confirmed" if accepted else "rejected"
            if len(pending["results"]) >= pending["expected"]:
                pending["event"].set()

    async def _handle_event(
        self, ev: dict[str, Any], source_url: str | None = None
    ) -> None:
        event_id = ev.get("id")
        if not isinstance(event_id, str) or not event_id:
            return
        if event_id in self._seen_ids:
            return
        if self.require_author and ev.get("pubkey") != self.require_author:
            return
        if self.verify_events and not verify_event(ev):
            self.debug("Ignoring invalid event signature/id")
            return
        self._seen_ids[event_id] = None
        if len(self._seen_ids) > EVENT_ID_CACHE:
            self._seen_ids.popitem(last=False)
        if self.on_event is None:
            return
        try:
            if self._callback_two_args:
                result = self.on_event(ev, source_url)  # type: ignore[call-arg]
            else:
                result = self.on_event(ev)
            if inspect.isawaitable(result):
                await result
        except Exception as exc:  # noqa: BLE001
            self.debug(f"Event handler error: {exc}")
