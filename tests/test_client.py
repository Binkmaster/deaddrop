import asyncio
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


class FakeRelay:
    def __init__(self, responder):
        self.responder = responder
        self.sub_id = None
        self.inbox: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def send(self, raw: str):
        msg = json.loads(raw)
        if msg[0] == "REQ":
            self.sub_id = msg[1]
        elif msg[0] == "EVENT":
            for response in self.responder(self.sub_id, msg[1]):
                self.inbox.append(json.dumps(response))

    async def recv(self):
        if self.inbox:
            return self.inbox.pop(0)
        await asyncio.sleep(5)


class TestClient(unittest.TestCase):
    def setUp(self):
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
        with mock.patch.dict(os.environ, {}, clear=True):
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
        def responder(sub_id, request_ev):
            msg = protocol.parse_message(request_ev["content"])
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
                tags=[["e", request_ev["id"]]],
            )
            (signer or self.server_key).sign_event(ev)
            return [
                ["OK", request_ev["id"], True, ""],
                ["EVENT", sub_id, to_dict(ev)],
            ]

        return responder

    def test_encrypted_roundtrip(self):
        client = self._client(retries=1, timeout=2)
        relay = FakeRelay(self._responder())
        with mock.patch.object(client_mod.websockets, "connect", return_value=relay), \
             mock.patch.dict(os.environ, {}, clear=True):
            reply = client.send_text("ping", message_id="msg-1")
        self.assertEqual(reply, "pong:ping")
        stored = json.loads(self.data_file.read_text())
        self.assertIn("msg-1", stored["burned_requests"])
        record = stored["received_messages"]["msg-1"]
        # Decrypted reply content is not retained by default.
        self.assertNotIn("payload_b64", record)
        self.assertEqual(record["attempt_number"], 1)
        self.assertEqual(record["user_uuid"], "msg-1")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                client.send_text("again", message_id="msg-1")

    def test_retain_replies_opt_in(self):
        self.env.write_text(self.env.read_text() + "DEADDROP_RETAIN_REPLIES=true\n")
        with mock.patch.dict(os.environ, {"DEADDROP_RETAIN_REPLIES": "true"}, clear=False):
            client = DeadDropClient(
                debug=False,
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                retries=1,
                timeout=2,
            )
        relay = FakeRelay(self._responder())
        with mock.patch.object(client_mod.websockets, "connect", return_value=relay), \
             mock.patch.dict(os.environ, {"DEADDROP_RETAIN_REPLIES": "true"}, clear=False):
            self.assertEqual(client.send_text("ping", message_id="msg-1b"), "pong:ping")
        stored = json.loads(self.data_file.read_text())
        record = stored["received_messages"]["msg-1b"]
        self.assertEqual(protocol.b64decode(record["payload_b64"]), b"pong:ping")

    def test_plaintext_roundtrip(self):
        self._write_env(encrypt=False)
        client = self._client(retries=1, timeout=2)
        relay = FakeRelay(self._responder(encrypt=False))
        with mock.patch.object(client_mod.websockets, "connect", return_value=relay), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(client.send_text("ping", message_id="msg-2"), "pong:ping")

    def test_validation_errors(self):
        client = self._client()
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                client.send_text("x", message_id="bad id")
            with self.assertRaises(ValueError):
                client.send_text("x", message_id="bad|id")

    def test_rejects_wrong_short_key(self):
        client = self._client(retries=1, timeout=0.2)
        relay = FakeRelay(self._responder(short_key_override="ZZZZZZZZZZZZ"))
        with mock.patch.object(client_mod.websockets, "connect", return_value=relay), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(client.send_text("ping", message_id="msg-3"))

    def test_rejects_forged_signature(self):
        client = self._client(retries=1, timeout=0.2)
        relay = FakeRelay(
            self._responder(
                signer=self.attacker, override_pub=self.server_key.public_key.hex()
            )
        )
        with mock.patch.object(client_mod.websockets, "connect", return_value=relay), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(client.send_text("ping", message_id="msg-4"))

    def test_retry_uses_fresh_identity(self):
        client = self._client(retries=2, timeout=0.2)
        seen = []

        def responder(sub_id, request_ev):
            msg = protocol.parse_message(request_ev["content"])
            seen.append((msg["user_uuid"], msg["short_key"]))
            if len(seen) == 1:
                return [["OK", request_ev["id"], True, ""]]
            return self._responder()(sub_id, request_ev)

        relays = [FakeRelay(responder) for _ in range(4)]
        with mock.patch.object(client_mod.websockets, "connect", side_effect=relays), \
             mock.patch.object(client_mod.time, "sleep"), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(client.send_text("ping", message_id="msg-5"), "pong:ping")
        self.assertEqual(len(seen), 2)
        # Logical UUID stays stable so the server can replay idempotently;
        # only the one-time short key rotates.
        self.assertEqual(seen[0][0], "msg-5")
        self.assertEqual(seen[1][0], "msg-5")
        self.assertNotEqual(seen[0][1], seen[1][1])

    def test_invalid_encrypt_value_raises(self):
        with mock.patch.dict(os.environ, {"DEADDROP_ENCRYPT": "enabled"}, clear=False):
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
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )
        self.assertIn(f"CLIENT_PRIVATE_KEY={bad}", self.env.read_text())

    def test_corrupt_state_file_fails_closed(self):
        self.data_file.write_text("{not json")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                DeadDropClient(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                )

    def test_missing_server_key_raises_after_writing_client_keys(self):
        self.env.write_text(f"CLIENT_PRIVATE_KEY={self.client_key.hex()}\n")
        with mock.patch.dict(os.environ, {}, clear=True):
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
