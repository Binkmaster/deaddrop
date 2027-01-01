"""DeadDropClient — requester half of a two-party dead drop over Nostr.

Synchronous API::

    client = DeadDropClient(debug=False, retries=2, timeout=60)
    reply = client.send_text("hello")

Each call is a one-shot request/reply: a stable logical ``uuid`` and a fresh
one-time ``short_key`` envelope is published on the relays (retries keep the
``uuid`` so the server can replay the cached reply idempotently), and the reply
signed by the pinned server key and linked by ``e`` tag is returned. Payloads
are encrypted to the peer key with NIP-44 by default (``DEADDROP_ENCRYPT``).

Transport is delegated to :class:`deaddrop.relay.RelayPool`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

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
DEFAULT_DATA_FILE = BASE_DIR / "client_data.json"


class DeadDropClient:
    def __init__(
        self,
        debug: bool = False,
        retries: int = 1,
        timeout: float = 90,
        env_file: str | os.PathLike[str] = DEFAULT_ENV_FILE,
        config_file: str | os.PathLike[str] = DEFAULT_CONFIG_FILE,
        data_file: str | os.PathLike[str] = DEFAULT_DATA_FILE,
    ):
        self.debug_enabled = debug
        self.retries = max(1, min(int(retries), 5))
        self.timeout = max(0.05, float(timeout))
        self.env_file = Path(env_file)
        self._load_config(config_file)
        self._setup_keys()
        self._load_data(data_file)
        self.debug(f"DeadDropClient initialized: {self.retries} retries, {self.timeout}s timeout")

    def debug(self, msg: str) -> None:
        if self.debug_enabled:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)

    def _load_config(self, config_file: str | os.PathLike[str]) -> None:
        load_dotenv(self.env_file)
        if not os.path.exists(config_file):
            raise FileNotFoundError(f"Configuration file {config_file} not found")
        with open(config_file, "r", encoding="utf-8") as fh:
            config = json.load(fh)
        self.relay_urls: list[str] = list(config["relays"])
        self.encrypt = parse_bool_env("DEADDROP_ENCRYPT", default=True)
        self.retain_replies = parse_bool_env("DEADDROP_RETAIN_REPLIES", default=False)

    def _setup_keys(self) -> None:
        load_dotenv(self.env_file)
        self.private_key = load_or_create_key(self.env_file, "CLIENT")
        self.public_key = self.private_key.public_key.hex()
        self.server_pubkey = require_pubkey("SERVER")

    def _load_data(self, data_file: str | os.PathLike[str]) -> None:
        self.store = JsonStore(
            data_file,
            lambda: {
                "burned_requests": [],
                "received_messages": {},
                "relay_health": {},
                "bad_relays": [],
            },
            strict=True,
        )
        for key, value in {
            "burned_requests": [],
            "received_messages": {},
            "relay_health": {},
            "bad_relays": [],
        }.items():
            self.store.data.setdefault(key, value)
        self.data = self.store.data
        self.relay_health = RelayHealth(self.relay_urls, self.data, save=self.store.save)

    def _save(self) -> None:
        self.store.save()

    # ------------------------------------------------------------------
    # Payload sealing (NIP-44 unless explicitly disabled)
    # ------------------------------------------------------------------

    def encode_request_payload(self, plaintext: str) -> bytes:
        if self.encrypt:
            return crypto.seal(self.private_key, self.server_pubkey, plaintext).encode(
                "ascii"
            )
        return plaintext.encode("utf-8")

    def decode_reply_payload(self, payload: bytes) -> bytes:
        if self.encrypt:
            plaintext = crypto.unseal(
                self.private_key, self.server_pubkey, payload.decode("ascii")
            )
            return plaintext.encode("utf-8")
        return payload

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def send(self, payload: bytes | str, message_id: str | None = None) -> bytes | None:
        """Send one dead-drop message and return the reply payload bytes."""
        if isinstance(payload, bytes):
            text = payload.decode("utf-8")
        else:
            text = payload
        base_id = message_id or str(uuid.uuid4())
        if not protocol.USER_ID_RE.match(base_id) or protocol.SEP in base_id:
            raise ValueError("Invalid message_id")
        if base_id in self.data["burned_requests"]:
            raise ValueError(f"Message id already used: {base_id}")

        JsonStore.append_capped(self.data["burned_requests"], base_id)
        self._save()

        for attempt in range(1, self.retries + 1):
            short_key = secrets.token_urlsafe(9)
            self.debug(f"Attempt {attempt}/{self.retries}")
            reply = asyncio.run(
                self._attempt_request(base_id, short_key, text, attempt)
            )
            if reply is not None:
                return reply
            if attempt < self.retries:
                wait_seconds = min(5 * attempt, 15)
                self.debug(f"Attempt {attempt} failed; retrying in {wait_seconds}s")
                time.sleep(wait_seconds)
        self.debug(f"All {self.retries} attempts failed")
        return None

    def send_text(self, text: str, message_id: str | None = None) -> str | None:
        reply = self.send(text, message_id=message_id)
        return reply.decode("utf-8") if reply is not None else None

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _create_event(self, content: str) -> Event:
        event = Event(
            content=content,
            public_key=self.public_key,
            created_at=int(datetime.now(timezone.utc).timestamp()),
            kind=1,
            tags=[],
        )
        self.private_key.sign_event(event)
        return event

    async def _attempt_request(
        self,
        base_id: str,
        short_key: str,
        text: str,
        attempt_num: int,
    ) -> bytes | None:
        request_payload = self.encode_request_payload(text)
        content = protocol.build_message(base_id, short_key, request_payload)
        event = self._create_event(content)
        self.debug(f"Publishing request {event.id[:12]}...")

        result: dict = {"found": False, "payload": None, "relay": None, "event_id": None}
        found_event = asyncio.Event()

        async def on_event(reply_ev: dict, relay_url: str | None = None) -> None:
            if result["found"] or not isinstance(reply_ev, dict):
                return
            author = reply_ev.get("pubkey", "")
            if author != self.server_pubkey:
                self.debug(f"Ignoring reply from wrong author: {author[:16]}...")
                return
            if not verify_event(reply_ev):
                self.debug("Ignoring reply with invalid signature or id")
                return
            if not protocol.reply_event_links(reply_ev, event.id):
                self.debug("Ignoring reply without matching e-tag")
                return
            payload = protocol.match_reply(
                (reply_ev.get("content") or "").strip(),
                expected_uuid=base_id,
                expected_short_key=short_key,
                created_at=reply_ev.get("created_at"),
            )
            if payload is None:
                self.debug("Ignoring invalid/unmatched reply")
                return
            try:
                decoded = self.decode_reply_payload(payload)
            except Exception as exc:  # noqa: BLE001
                self.debug(f"Could not decrypt reply: {exc}")
                return
            result.update(
                found=True,
                payload=decoded,
                relay=relay_url,
                event_id=reply_ev.get("id", ""),
            )
            found_event.set()

        pool = RelayPool(
            self.relay_urls,
            on_event=on_event,
            subscribe_filter=lambda: {
                "kinds": [1],
                "authors": [self.server_pubkey],
                "limit": 200,
                "since": int(time.time()) - 300,
            },
            require_author=self.server_pubkey,
            verify_events=True,
            debug=self.debug_enabled,
            name="deaddrop-client",
            health=self.relay_health,
        )
        await pool.start()
        try:
            await pool.wait_ready(timeout=min(2.0, self.timeout))
            await pool.publish(event)
            try:
                await asyncio.wait_for(found_event.wait(), timeout=self.timeout)
            except asyncio.TimeoutError:
                self.debug("Timed out waiting for reply")
        finally:
            await pool.stop()

        if result["found"] and result["payload"] is not None:
            record = {
                "relay": result["relay"],
                "timestamp": int(time.time()),
                "response_event_id": result["event_id"],
                "request_event_id": event.id,
                "user_uuid": base_id,
                "attempt_number": attempt_num,
            }
            if self.retain_replies:
                record["payload_b64"] = protocol.b64encode(result["payload"])
            received = self.data["received_messages"]
            received[base_id] = record
            while len(received) > protocol.DATA_LIST_CAP:
                oldest = min(received, key=lambda k: received[k].get("timestamp", 0))
                del received[oldest]
            self._save()
            return result["payload"]
        return None


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Send a one-shot dead-drop message over Nostr"
    )
    parser.add_argument("--message", "-m", default=None, help="message text (prompt if omitted)")
    parser.add_argument("--retry", "-r", type=int, default=1)
    parser.add_argument("--timeout", "-t", type=float, default=90)
    parser.add_argument("--debug", "-d", action="store_true")
    parser.add_argument("--id", default=None, help="optional message id (uuid)")
    args = parser.parse_args(argv)

    if not 1 <= args.retry <= 5:
        print("Retry attempts must be between 1 and 5")
        raise SystemExit(1)
    message = args.message
    if message is None:
        try:
            message = input("Message: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
    try:
        client = DeadDropClient(debug=args.debug, retries=args.retry, timeout=args.timeout)
        reply = client.send_text(message, message_id=args.id)
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
    if reply is None:
        print("Failed to get a reply", file=sys.stderr)
        raise SystemExit(1)
    print(reply)
