import asyncio
import inspect
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from nostr.event import Event
from nostr.key import PrivateKey

from deaddrop import client as client_mod
from deaddrop import crypto, protocol
from deaddrop.client import DeadDropClient

UUID = "00000000-0000-4000-8000-000000000003"


def to_dict(ev: Event) -> dict:
    return {
        "id": ev.id,
        "pubkey": ev.public_key,
        "created_at": ev.created_at,
        "kind": ev.kind,
        "tags": ev.tags,
        "content": ev.content,
        "sig": ev.signature,
    }


class FakePool:
    """Stand-in for deaddrop.relay.RelayPool used to drive client tests."""

    responder = None
    last = None

    def __init__(
        self,
        relays,
        *,
        on_event=None,
        subscribe_filter=None,
        require_author=None,
        verify_events=True,
        debug=False,
        name="",
        health=None,
        **kwargs,
    ):
        self.relays = relays
        self.on_event = on_event
        self.require_author = require_author
        self.published = []
        self.stopped = False
        FakePool.last = self

    async def start(self):
        pass

    async def stop(self):
        self.stopped = True

    async def wait_ready(self, timeout=5.0, min_links=1):
        return True

    async def publish(self, event, *, wait_ok_timeout=0.0):
        self.published.append(event)
        if FakePool.responder is not None:
            result = FakePool.responder(self, event)
            if inspect.isawaitable(result):
                await result
        return {
            "queued": list(self.relays),
            "confirmed": [],
            "rejected": [],
            "unconfirmed": [],
            "failed": [],
        }

    async def deliver(self, ev: dict):
        assert self.on_event is not None
        result = self.on_event(ev, "wss://relay.example.com")
        if inspect.isawaitable(result):
            await result


class TestClient(unittest.TestCase):
    def setUp(self):
        FakePool.responder = None
        FakePool.last = None
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.client_key = PrivateKey()
        self.server_key = PrivateKey()
        self.attacker = PrivateKey()
        self.env = self.dir / ".env"
        self.config = self.dir / "config.json"
        self.data_file = self.dir / "client_data.json"
        self.config.write_text(json.dumps({"relays": ["wss://relay.example.com"]}))
        self._write_env(encrypt=True)

    def tearDown(self):
        self.td.cleanup()

    def _write_env(self, encrypt: bool):
        self.env.write_text(
            "\n".join(
                [
                    f"CLIENT_PRIVATE_KEY={self.client_key.hex()}",
                    f"CLIENT_PUBLIC_KEY={self.client_key.public_key.hex()}",
                    f"SERVER_PUBLIC_KEY={self.server_key.public_key.hex()}",
                    f"DEADDROP_ENCRYPT={'true' if encrypt else 'false'}",
                    "DEADDROP_DEBUG=false",
                ]
            )
            + "\n"
        )
        os.chmod(self.env, 0o600)

    def _client(self, **kwargs):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
            client_mod, "RelayPool", FakePool
        ):
            return DeadDropClient(
                debug=False,
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                **kwargs,
            )

    def _responder(
        self,
        reply_for=lambda text: f"pong:{text}",
        *,
        encrypt=True,
        signer=None,
        override_pub=None,
        short_key_override=None,
    ):
        def responder(pool, request_ev):
            msg = protocol.parse_message(request_ev.content)
            if encrypt:
                text = crypto.unseal(
                    self.server_key,
                    self.client_key.public_key.hex(),
                    msg["payload"].decode("ascii"),
                )
            else:
                text = msg["payload"].decode()
            reply_text = reply_for(text)
            payload = (
                crypto.seal(
                    self.server_key, self.client_key.public_key.hex(), reply_text
                ).encode("ascii")
                if encrypt
                else reply_text.encode()
            )
            reply_key = (
                short_key_override if short_key_override is not None else msg["short_key"]
            )
            ev = Event(
                content=protocol.build_message(msg["user_uuid"], reply_key, payload),
                public_key=override_pub or self.server_key.public_key.hex(),
                created_at=int(time.time()),
                kind=1,
                tags=[["e", request_ev.id]],
            )
            (signer or self.server_key).sign_event(ev)
            return pool.deliver(to_dict(ev))

        return responder

    def _send(self, client, text, **kwargs):
        with mock.patch.object(client_mod, "RelayPool", FakePool), \
             mock.patch.dict(os.environ, {}, clear=True):
            return client.send_text(text, **kwargs)

    def test_encrypted_roundtrip(self):
        client = self._client(retries=1, timeout=2)
        FakePool.responder = self._responder()
        reply = self._send(client, "ping", message_id="msg-1")
        self.assertEqual(reply, "pong:ping")
        stored = json.loads(self.data_file.read_text())
        self.assertIn("msg-1", stored["burned_requests"])
        record = stored["received_messages"]["msg-1"]
        # Decrypted reply content is not retained by default.
        self.assertNotIn("payload_b64", record)
        self.assertEqual(record["attempt_number"], 1)
        self.assertEqual(record["user_uuid"], "msg-1")
        self.assertEqual(record["relay"], "wss://relay.example.com")
        with mock.patch.object(client_mod, "RelayPool", FakePool), \
             mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                client.send_text("again", message_id="msg-1")

    def test_retain_replies_opt_in(self):
        self.env.write_text(self.env.read_text() + "DEADDROP_RETAIN_REPLIES=true\n")
        with mock.patch.dict(os.environ, {"DEADDROP_RETAIN_REPLIES": "true"}, clear=False), \
             mock.patch.object(client_mod, "RelayPool", FakePool):
            client = DeadDropClient(
                debug=False,
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                retries=1,
                timeout=2,
            )
        FakePool.responder = self._responder()
        with mock.patch.object(client_mod, "RelayPool", FakePool), \
             mock.patch.dict(os.environ, {"DEADDROP_RETAIN_REPLIES": "true"}, clear=False):
            self.assertEqual(client.send_text("ping", message_id="msg-1b"), "pong:ping")
        stored = json.loads(self.data_file.read_text())
        record = stored["received_messages"]["msg-1b"]
        self.assertEqual(protocol.b64decode(record["payload_b64"]), b"pong:ping")

    def test_plaintext_roundtrip(self):
        self._write_env(encrypt=False)
        client = self._client(retries=1, timeout=2)
        FakePool.responder = self._responder(encrypt=False)
        self.assertEqual(self._send(client, "ping", message_id="msg-2"), "pong:ping")

    def test_validation_errors(self):
        client = self._client()
        with mock.patch.object(client_mod, "RelayPool", FakePool), \
             mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                client.send_text("x", message_id="bad id")
            with self.assertRaises(ValueError):
                client.send_text("x", message_id="bad|id")

    def test_rejects_wrong_short_key(self):
        client = self._client(retries=1, timeout=0.05)
        FakePool.responder = self._responder(short_key_override="ZZZZZZZZZZZZ")
        self.assertIsNone(self._send(client, "ping", message_id="msg-3"))

    def test_rejects_forged_signature(self):
        client = self._client(retries=1, timeout=0.05)
        FakePool.responder = self._responder(
            signer=self.attacker, override_pub=self.server_key.public_key.hex()
        )
        self.assertIsNone(self._send(client, "ping", message_id="msg-4"))

    def test_retry_uses_fresh_identity(self):
        client = self._client(retries=2, timeout=0.05)
        calls = []

        def responder(pool, request_ev):
            calls.append(request_ev)
            if len(calls) == 1:
                return None  # no reply on attempt 1
            return self._responder()(pool, request_ev)

        FakePool.responder = responder
        with mock.patch.object(client_mod, "RelayPool", FakePool), \
             mock.patch.object(client_mod.time, "sleep"), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(client.send_text("ping", message_id="msg-5"), "pong:ping")
        self.assertEqual(len(calls), 2)
        parsed1 = protocol.parse_message(calls[0].content)
        parsed2 = protocol.parse_message(calls[1].content)
        self.assertEqual(parsed1["user_uuid"], "msg-5")
        self.assertEqual(parsed2["user_uuid"], "msg-5")
        self.assertNotEqual(parsed1["short_key"], parsed2["short_key"])
        stored = json.loads(self.data_file.read_text())
        self.assertEqual(
            stored["received_messages"]["msg-5"]["attempt_number"], 2
        )

    def test_invalid_encrypt_value_raises(self):
        with mock.patch.dict(os.environ, {"DEADDROP_ENCRYPT": "enabled"}, clear=False), \
             mock.patch.object(client_mod, "RelayPool", FakePool):
            with self.assertRaises(ValueError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )

    def test_invalid_existing_key_is_not_replaced(self):
        bad = "z" * 64
        self.env.write_text(
            f"CLIENT_PRIVATE_KEY={bad}\nSERVER_PUBLIC_KEY={self.server_key.public_key.hex()}\n"
        )
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(client_mod, "RelayPool", FakePool):
            with self.assertRaises(ValueError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )
        self.assertIn(f"CLIENT_PRIVATE_KEY={bad}", self.env.read_text())

    def test_corrupt_state_file_fails_closed(self):
        self.data_file.write_text("{not json")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(client_mod, "RelayPool", FakePool):
            with self.assertRaises(RuntimeError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )

    def test_missing_server_key_raises_after_writing_client_keys(self):
        self.env.write_text(f"CLIENT_PRIVATE_KEY={self.client_key.hex()}\n")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(client_mod, "RelayPool", FakePool):
            with self.assertRaises(ValueError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )
        text = self.env.read_text()
        self.assertIn(f"CLIENT_PUBLIC_KEY={self.client_key.public_key.hex()}", text)
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
