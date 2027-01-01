"""DeadDropServer — responder half of a two-party dead drop over Nostr.

Listens for kind-1 request events signed by the pinned client public key,
passes the decoded payload to a handler, and publishes a signed reply event
carrying the same ``uuid``/``short_key`` envelope with an ``e`` tag back to
the request.

Handler signature::

    def handler(payload: str, meta: dict) -> str | bytes | None

Returning ``None`` (or empty bytes) sends no reply. Handlers may be sync
(executed in a worker thread so blocking work does not stall the event loop)
or async callables.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import websockets
from dotenv import load_dotenv
from nostr.event import Event
from nostr.key import PrivateKey

from . import crypto, protocol
from .nostr_verify import verify_event
from .storage import JsonStore, RelayHealth, notice_is_bad, parse_bool_env, upsert_env

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = BASE_DIR / ".env"
DEFAULT_CONFIG_FILE = BASE_DIR / "config.json"
DEFAULT_DATA_FILE = BASE_DIR / "server_data.json"

DEFAULT_RESUBSCRIBE_SECONDS = 300
DEFAULT_LOOKBACK_SECONDS = 1800
RELAY_FAILURE_THRESHOLD = 3


def debug_print(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def echo_handler(payload: str, meta: dict) -> str:
    """Default demo handler: echo the message back."""
    return payload


Handler = Callable[[str, dict], Any]


class DeadDropServer:
    def __init__(
        self,
        env_file: str | os.PathLike[str] = DEFAULT_ENV_FILE,
        config_file: str | os.PathLike[str] = DEFAULT_CONFIG_FILE,
        data_file: str | os.PathLike[str] = DEFAULT_DATA_FILE,
        handler: Handler | None = None,
        debug: bool | None = None,
    ):
        load_dotenv(env_file)
        self.env_file = Path(env_file)
        if debug is None:
            debug = os.getenv("DEADDROP_DEBUG", "false").lower() in (
                "true", "1", "yes", "on",
            )
        self.debug_enabled = bool(debug)

        # --- server identity (private key is the source of truth) ---
        # Generate only when absent/empty; a malformed existing key is fatal
        # so a typo can never silently rotate the server's identity.
        priv_hex = os.getenv("SERVER_PRIVATE_KEY", "").strip()
        if not priv_hex:
            self.private_key = PrivateKey()
        else:
            if len(priv_hex) != 64:
                raise ValueError(
                    "SERVER_PRIVATE_KEY is invalid (expected 64 hex chars); refusing to replace it"
                )
            try:
                self.private_key = PrivateKey(bytes.fromhex(priv_hex))
            except Exception as exc:
                raise ValueError(
                    "SERVER_PRIVATE_KEY is invalid; refusing to replace it"
                ) from exc
        upsert_env(self.env_file, "SERVER_PRIVATE_KEY", self.private_key.hex())
        self.public_key = self.private_key.public_key.hex()
        upsert_env(self.env_file, "SERVER_PUBLIC_KEY", self.public_key)

        self.client_pubkey = os.getenv("CLIENT_PUBLIC_KEY", "").strip()
        if len(self.client_pubkey) != 64:
            raise ValueError(
                "CLIENT_PUBLIC_KEY must be set to the client's 64-hex public key in .env"
            )

        with open(config_file, "r", encoding="utf-8") as fh:
            config = json.load(fh)
        self.base_relays: list[str] = list(config["relays"])
        # Fail closed: an unrecognized value raises instead of silently
        # publishing plaintext.
        self.encrypt = parse_bool_env("DEADDROP_ENCRYPT", default=True)

        self.store = JsonStore(data_file, self._default_data, strict=True)
        for key, value in self._default_data().items():
            self.store.data.setdefault(key, value)
        self.data = self.store.data
        if not isinstance(self.data.get("processed_events"), dict):
            self.data["processed_events"] = {}
        if not isinstance(self.data.get("completed"), dict):
            self.data["completed"] = {}
        try:
            quarantine_seconds = int(
                os.getenv("DEADDROP_RELAY_QUARANTINE_SECONDS", "900")
            )
        except ValueError as exc:
            raise ValueError("DEADDROP_RELAY_QUARANTINE_SECONDS must be an integer") from exc
        self.relay_health = RelayHealth(
            self.base_relays,
            self.data,
            save=self.store.save,
            quarantine_seconds=quarantine_seconds,
        )
        self._inflight: set[str] = set()

        self.handler: Handler = handler or echo_handler
        self.max_request_age = int(
            os.getenv("DEADDROP_MAX_REQUEST_AGE", protocol.DEFAULT_MAX_REQUEST_AGE)
        )
        self.resubscribe_seconds = int(
            os.getenv("DEADDROP_RESUBSCRIBE_SECONDS", DEFAULT_RESUBSCRIBE_SECONDS)
        )
        self.lookback_seconds = int(
            os.getenv("DEADDROP_LOOKBACK_SECONDS", DEFAULT_LOOKBACK_SECONDS)
        )
        self.debug(
            f"DeadDropServer pubkey: {self.public_key} | client: {self.client_pubkey}"
        )
        self.debug(f"Payload encryption: {'on' if self.encrypt else 'off'}")

    @staticmethod
    def _default_data() -> dict:
        return {
            # exact event IDs seen -> unix time first seen
            "processed_events": {},
            # logical request UUID -> cached reply payload (idempotency)
            "completed": {},
            "relay_health": {},
            "bad_relays": [],
            "replies": {},
        }

    def debug(self, msg: str) -> None:
        if self.debug_enabled:
            debug_print(msg)

    def _save(self) -> None:
        self.store.save()

    # ------------------------------------------------------------------
    # Payload sealing
    # ------------------------------------------------------------------

    def decode_payload(self, payload: bytes) -> str | None:
        try:
            if self.encrypt:
                ciphertext = payload.decode("ascii")
                return crypto.unseal(self.private_key, self.client_pubkey, ciphertext)
            return payload.decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            self.debug(f"Could not decode payload: {exc}")
            return None

    def encode_reply_payload(self, plaintext: str) -> bytes:
        if self.encrypt:
            return crypto.seal(self.private_key, self.client_pubkey, plaintext).encode(
                "ascii"
            )
        return plaintext.encode("utf-8")

    # ------------------------------------------------------------------
    # Publishing
    # ------------------------------------------------------------------

    @staticmethod
    def _event_payload(event: Event) -> list:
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

    async def _publish_one(self, url: str, payload: list, event_id: str) -> bool:
        try:
            async with websockets.connect(
                url, open_timeout=8, close_timeout=2, ping_interval=30
            ) as ws:
                await ws.send(json.dumps(payload))
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        raw = await asyncio.wait_for(
                            ws.recv(), timeout=max(0.05, deadline - time.monotonic())
                        )
                    except asyncio.TimeoutError:
                        break
                    try:
                        msg = json.loads(raw)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    if (
                        isinstance(msg, list)
                        and len(msg) >= 3
                        and msg[0] == "OK"
                        and msg[1] == event_id
                    ):
                        if msg[2]:
                            return True
                        reason = msg[3] if len(msg) > 3 else "unknown"
                        self.debug(f"Relay {url} rejected event: {reason}")
                        return False
                self.debug(f"Relay {url} sent no OK for {event_id[:12]}")
                return True
        except Exception as exc:  # noqa: BLE001
            self.debug(f"Publish failed to {url}: {exc}")
            return False

    async def publish_event(self, event: Event, relays: list[str]) -> bool:
        payload = self._event_payload(event)
        results = await asyncio.gather(
            *(self._publish_one(url, payload, event.id) for url in relays)
        )
        return any(results)

    # ------------------------------------------------------------------
    # Inbound request handling
    # ------------------------------------------------------------------

    def _prune(self, now: int) -> None:
        cutoff = now - (self.max_request_age + 600)
        processed = self.data["processed_events"]
        stale = [
            k
            for k, ts in processed.items()
            if not isinstance(ts, (int, float)) or ts < cutoff
        ]
        for key in stale:
            del processed[key]
        if len(processed) > 100000:
            for key, _ in sorted(
                processed.items(), key=lambda item: item[1]
            )[: len(processed) - 100000]:
                del processed[key]
        completed = self.data["completed"]
        stale_uuid = [
            u
            for u, entry in completed.items()
            if not isinstance(entry, dict) or entry.get("timestamp", 0) < cutoff
        ]
        for u in stale_uuid:
            del completed[u]

    async def _send_reply(
        self, message: dict, event_id: str, reply_payload: bytes
    ) -> bool:
        try:
            reply_content = protocol.build_message(
                message["user_uuid"], message["short_key"], reply_payload
            )
        except ValueError as exc:
            self.debug(f"Refusing to build reply: {exc}")
            return False
        reply_event = Event(
            content=reply_content,
            public_key=self.public_key,
            created_at=int(datetime.now(timezone.utc).timestamp()),
            kind=1,
            tags=[["e", event_id]],
        )
        self.private_key.sign_event(reply_event)
        relays = self.relay_health.get_healthy_relays()
        ok = await self.publish_event(reply_event, relays)
        if ok:
            self.data["replies"][message["user_uuid"]] = {
                "timestamp": int(time.time()),
                "request_event_id": event_id,
                "reply_event_id": reply_event.id,
            }
            self._save()
            self.debug(f"Replied to request ({reply_event.id[:12]}...)")
        else:
            self.debug("Failed to publish reply on all relays")
        return ok

    async def handle_event(self, ev: dict) -> None:
        content = (ev.get("content") or "").strip()
        event_id = ev.get("id") or ""
        author = ev.get("pubkey") or ""
        if not event_id or not content:
            return
        if author != self.client_pubkey:
            self.debug(f"Ignoring event from wrong author: {author[:16]}...")
            return
        if not verify_event(ev):
            self.debug("Ignoring event with invalid signature or id")
            return

        message = protocol.parse_message(content)
        if message is None:
            self.debug("Ignoring malformed message envelope")
            return
        if not protocol.message_fresh(
            ev.get("created_at"), max_age=self.max_request_age
        ):
            self.debug("Ignoring stale or future-dated request")
            return

        processed = self.data["processed_events"]
        now = int(time.time())
        if event_id in processed:
            return
        self._prune(now)
        uuid = message["user_uuid"]
        completed = self.data["completed"]

        # Idempotent retry: a logical UUID that already completed replays the
        # cached reply payload under this attempt's fresh short key without
        # re-running the handler.
        cached_entry = completed.get(uuid)
        if isinstance(cached_entry, dict):
            processed[event_id] = now
            self._save()
            cached_b64 = cached_entry.get("reply_payload_b64")
            if cached_b64:
                self.debug("Replaying cached reply for duplicate request UUID")
                await self._send_reply(
                    message, event_id, protocol.b64decode(cached_b64)
                )
            else:
                self.debug("Duplicate of a completed no-reply request; ignoring")
            return

        if uuid in self._inflight:
            self.debug("Request UUID already in flight; ignoring duplicate")
            return

        payload = self.decode_payload(message["payload"])
        if payload is None:
            return

        # Mark before awaiting the handler so concurrent workers cannot
        # double-process, and persist so a restart cannot replay the event.
        self._inflight.add(uuid)
        processed[event_id] = now
        self._save()
        meta = {
            "uuid": uuid,
            "short_key": message["short_key"],
            "author": author,
            "event_id": event_id,
            "created_at": ev.get("created_at"),
        }
        try:
            if inspect.iscoroutinefunction(self.handler):
                result = await self.handler(payload, meta)
            else:
                result = await asyncio.to_thread(self.handler, payload, meta)
        except Exception as exc:  # noqa: BLE001
            self.debug(f"Handler raised: {exc}")
            return
        finally:
            self._inflight.discard(uuid)

        if result is None or result == b"" or result == "":
            completed[uuid] = {
                "reply_payload_b64": None,
                "request_event_id": event_id,
                "timestamp": int(time.time()),
            }
            self._save()
            self.debug("Handler returned no reply")
            return
        reply_text = result.decode("utf-8") if isinstance(result, bytes) else str(result)

        reply_payload = self.encode_reply_payload(reply_text)
        completed[uuid] = {
            "reply_payload_b64": protocol.b64encode(reply_payload),
            "request_event_id": event_id,
            "timestamp": int(time.time()),
        }
        self._save()
        await self._send_reply(message, event_id, reply_payload)

    async def run(self) -> None:
        relays = self.relay_health.get_healthy_relays()
        self.debug(f"Starting DeadDropServer on {len(relays)}/{len(self.base_relays)} relays")
        workers = [RelayWorker(self, url) for url in relays]
        await asyncio.gather(*(w.run() for w in workers))


class RelayWorker:
    """One long-lived websocket per relay; this task owns every recv()."""

    def __init__(self, server: DeadDropServer, relay_url: str):
        self.server = server
        self.relay_url = relay_url
        self.health = server.relay_health
        slug = relay_url.rsplit("/", 1)[-1].replace(".", "-")
        self.sub_id = f"deaddrop-server-{slug}"
        self.last_sub = 0.0
        self.failures = 0
        self.ws = None

    async def run(self) -> None:
        while True:
            if self.health.is_bad(self.relay_url):
                wait = max(
                    1.0, min(30.0, self.health.seconds_until_retry(self.relay_url))
                )
                self.server.debug(
                    f"Relay {self.relay_url} quarantined; retry in {wait:.0f}s"
                )
                await asyncio.sleep(wait)
                continue
            try:
                async with websockets.connect(
                    self.relay_url,
                    ping_interval=30,
                    ping_timeout=30,
                    open_timeout=10,
                ) as ws:
                    self.ws = ws
                    self.failures = 0
                    self.health.mark_relay_good(self.relay_url)
                    self.server.debug(f"Connected to {self.relay_url}")
                    await self.subscribe_now()
                    await self.reader_loop()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.failures += 1
                self.server.debug(f"Relay {self.relay_url} error: {exc}")
                if self.failures >= RELAY_FAILURE_THRESHOLD:
                    self.health.mark_relay_bad(
                        self.relay_url, f"Connection failures: {str(exc)[:80]}"
                    )
                    await asyncio.sleep(60)
                else:
                    await asyncio.sleep(min(30, 2 * self.failures))
            finally:
                self.ws = None

    async def subscribe_now(self) -> None:
        since = int(time.time()) - self.server.lookback_seconds
        req = [
            "REQ",
            self.sub_id,
            {
                "kinds": [1],
                "authors": [self.server.client_pubkey],
                "limit": 100,
                "since": since,
            },
        ]
        await self.ws.send(json.dumps(req))
        self.last_sub = time.time()
        self.server.debug(f"Subscribed on {self.relay_url} since {since}")

    async def reader_loop(self) -> None:
        while True:
            if time.time() - self.last_sub > self.server.resubscribe_seconds:
                await self.subscribe_now()
            try:
                raw = await asyncio.wait_for(self.ws.recv(), timeout=2.0)
            except asyncio.TimeoutError:
                continue
            try:
                msg = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(msg, list) or not msg:
                continue
            kind = msg[0]
            if kind == "NOTICE":
                notice = msg[1] if len(msg) > 1 else ""
                self.server.debug(f"NOTICE from {self.relay_url}: {notice}")
                if notice_is_bad(notice):
                    self.health.mark_relay_bad(self.relay_url, f"Notice: {notice[:120]}")
                    return
            elif kind == "EOSE":
                continue
            elif (
                kind == "EVENT"
                and len(msg) >= 3
                and msg[1] == self.sub_id
                and isinstance(msg[2], dict)
            ):
                await self.server.handle_event(msg[2])
