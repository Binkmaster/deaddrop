"""DeadDropServer — responder half of a two-party dead drop over Nostr.

Listens for kind-1 request events signed by the pinned client public key,
passes the decoded payload to a handler, and publishes a signed reply event
carrying the same ``uuid``/``short_key`` envelope with an ``e`` tag back to
the request.

Transport is delegated to :class:`deaddrop.relay.RelayPool`; identity and
NIP-44 encryption come from the shared ``deaddrop.identity`` / ``crypto``
modules.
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

from dotenv import load_dotenv
from nostr.event import Event

from . import crypto, protocol
from .identity import load_or_create_key, require_pubkey
from .nostr_verify import verify_event
from .relay import RelayPool
from .storage import JsonStore, RelayHealth, parse_bool_env

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = BASE_DIR / ".env"
DEFAULT_CONFIG_FILE = BASE_DIR / "config.json"
DEFAULT_DATA_FILE = BASE_DIR / "server_data.json"

DEFAULT_LOOKBACK_SECONDS = 1800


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

        self.private_key = load_or_create_key(self.env_file, "SERVER")
        self.public_key = self.private_key.public_key.hex()
        self.client_pubkey = require_pubkey("CLIENT")

        with open(config_file, "r", encoding="utf-8") as fh:
            config = json.load(fh)
        self.base_relays: list[str] = list(config["relays"])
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
        self._relay_pool: RelayPool | None = None

        self.handler: Handler = handler or echo_handler
        self.max_request_age = int(
            os.getenv("DEADDROP_MAX_REQUEST_AGE", protocol.DEFAULT_MAX_REQUEST_AGE)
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
            "processed_events": {},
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
    # Payload sealing (NIP-44 unless explicitly disabled)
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
    # Publishing (through the shared RelayPool)
    # ------------------------------------------------------------------

    async def publish_event(self, event: Event) -> bool:
        if self._relay_pool is None:
            return False
        summary = await self._relay_pool.publish(event, wait_ok_timeout=2.0)
        return bool(summary.get("confirmed") or summary.get("unconfirmed"))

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
        ok = await self.publish_event(reply_event)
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
        pool = RelayPool(
            relays,
            on_event=self.handle_event,
            subscribe_filter=lambda: {
                "kinds": [1],
                "authors": [self.client_pubkey],
                "limit": 200,
                "since": int(time.time()) - self.lookback_seconds,
            },
            require_author=self.client_pubkey,
            verify_events=True,
            debug=self.debug_enabled,
            name="deaddrop-server",
            health=self.relay_health,
        )
        self._relay_pool = pool
        await pool.start()
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            raise
        finally:
            self._relay_pool = None
            await pool.stop()
