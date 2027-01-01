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

from deaddrop import crypto, protocol
from deaddrop.nostr_verify import verify_event
from deaddrop.server import DeadDropServer

UUID = "00000000-0000-4000-8000-000000000002"
KEY = "t8WvEnnQJOCq"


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


def sign_dict(priv: PrivateKey, content: str, created_at: int, tags=None, tamper=False) -> dict:
    ev = Event(
        content=content,
        public_key=priv.public_key.hex(),
        created_at=created_at,
        kind=1,
        tags=tags or [],
    )
    priv.sign_event(ev)
    if tamper:
        ev.content = ev.content + "!"
    return to_dict(ev)


class TestServer(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.client = PrivateKey()
        self.server = PrivateKey()
        self.env = self.dir / ".env"
        self.config = self.dir / "config.json"
        self.data_file = self.dir / "server_data.json"
        self.config.write_text(json.dumps({"relays": ["wss://relay.example.com"]}))
        self._write_env(encrypt=True)

    def tearDown(self):
        self.td.cleanup()

    def _write_env(self, encrypt: bool, client_pub: str | None = None):
        self.env.write_text(
            "\n".join(
                [
                    f"SERVER_PRIVATE_KEY={self.server.hex()}",
                    f"SERVER_PUBLIC_KEY={self.server.public_key.hex()}",
                    f"CLIENT_PUBLIC_KEY={client_pub if client_pub is not None else self.client.public_key.hex()}",
                    f"DEADDROP_ENCRYPT={'true' if encrypt else 'false'}",
                    "DEADDROP_DEBUG=false",
                ]
            )
            + "\n"
        )
        os.chmod(self.env, 0o600)

    def _make(self, handler=None, encrypt=True):
        self._write_env(encrypt=encrypt)
        with mock.patch.dict(os.environ, {}, clear=True):
            return DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=handler,
                debug=False,
            )

    def _request(self, text: str, *, encrypt=True, created_at=None, signer=None) -> dict:
        payload = (
            crypto.seal(self.client, self.server.public_key.hex(), text).encode("ascii")
            if encrypt
            else text.encode()
        )
        content = protocol.build_message(UUID, KEY, payload)
        return sign_dict(
            signer or self.client,
            content,
            created_at if created_at is not None else int(time.time()),
        )

    def test_encrypted_roundtrip(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=lambda payload, meta: f"pong:{payload}",
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)
            req = self._request("ping")
            asyncio.run(server.handle_event(req))

            server.publish_event.assert_awaited_once()
            published = server.publish_event.await_args.args[0]
            self.assertIsInstance(published, Event)
            self.assertEqual(published.tags, [["e", req["id"]]])
            self.assertTrue(verify_event(to_dict(published)))

            parsed = protocol.parse_message(published.content)
            self.assertEqual(parsed["user_uuid"], UUID)
            self.assertEqual(parsed["short_key"], KEY)
            reply = crypto.unseal(
                self.client, self.server.public_key.hex(), parsed["payload"].decode("ascii")
            )
            self.assertEqual(reply, "pong:ping")

            stored = json.loads(self.data_file.read_text())
            self.assertIn(req["id"], stored["processed_events"])
            self.assertIn(UUID, stored["completed"])
            self.assertIsNotNone(stored["completed"][UUID]["reply_payload_b64"])
            self.assertIn(UUID, stored["replies"])

            # duplicate ignored
            asyncio.run(server.handle_event(req))
            self.assertEqual(server.publish_event.await_count, 1)

    def test_plaintext_roundtrip_when_encryption_disabled(self):
        self._write_env(encrypt=False)
        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=lambda payload, meta: f"echo:{payload}",
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)
            req = self._request("hello", encrypt=False)
            asyncio.run(server.handle_event(req))
            published = server.publish_event.await_args.args[0]
            parsed = protocol.parse_message(published.content)
            self.assertEqual(parsed["payload"], b"echo:hello")

    def test_async_handler(self):
        async def handler(payload, meta):
            await asyncio.sleep(0)
            return f"async:{payload}:{meta['uuid']}"

        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=handler,
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)
            asyncio.run(server.handle_event(self._request("hi")))
            published = server.publish_event.await_args.args[0]
            parsed = protocol.parse_message(published.content)
            reply = crypto.unseal(
                self.client, self.server.public_key.hex(), parsed["payload"].decode("ascii")
            )
            self.assertEqual(reply, f"async:hi:{UUID}")

    def test_handler_none_sends_no_reply_but_burns(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=lambda payload, meta: None,
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)
            req = self._request("hi")
            asyncio.run(server.handle_event(req))
            server.publish_event.assert_not_awaited()
            self.assertIn(UUID, server.data["completed"])
            self.assertIsNone(server.data["completed"][UUID]["reply_payload_b64"])

    def test_rejections(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=lambda payload, meta: "ok",
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)

            valid = self._request("ping")
            tampered = dict(valid)
            tampered["content"] = valid["content"] + "!"
            now = int(time.time())
            bad_cases = {
                "wrong author": self._request("ping", signer=PrivateKey()),
                "tampered": tampered,
                "stale": self._request("ping", created_at=now - 9000),
                "future": self._request("ping", created_at=now + 9000),
                "malformed": sign_dict(self.client, "garbage", now),
                "undecryptable": sign_dict(
                    self.client,
                    protocol.build_message(UUID, KEY, b"not-a-ciphertext"),
                    now,
                ),
            }
            for name, ev in bad_cases.items():
                with self.subTest(name=name):
                    asyncio.run(server.handle_event(ev))
            server.publish_event.assert_not_awaited()
            # Malformed / wrong-author / undecryptable events are not burned.
            self.assertNotIn(bad_cases["malformed"]["id"], server.data["processed_events"])

    def test_retry_with_same_uuid_replays_cached_reply(self):
        calls = []

        def handler(payload, meta):
            calls.append(meta["uuid"])
            return f"processed:{payload}"

        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.data_file,
                handler=handler,
                debug=False,
            )
            server.publish_event = mock.AsyncMock(return_value=True)
            req1 = self._request("ping")
            asyncio.run(server.handle_event(req1))

            # Retry: same logical UUID, fresh short key (and new event id).
            key2 = "retryKey12345"
            payload = crypto.seal(
                self.client, self.server.public_key.hex(), "ping"
            ).encode("ascii")
            content2 = protocol.build_message(UUID, key2, payload)
            req2 = sign_dict(self.client, content2, int(time.time()))
            self.assertNotEqual(req1["id"], req2["id"])
            asyncio.run(server.handle_event(req2))

            self.assertEqual(calls, [UUID])  # handler ran once only
            self.assertEqual(server.publish_event.await_count, 2)
            replay_event = server.publish_event.await_args.args[0]
            self.assertEqual(replay_event.tags, [["e", req2["id"]]])
            parsed = protocol.parse_message(replay_event.content)
            self.assertEqual(parsed["short_key"], key2)
            self.assertEqual(parsed["user_uuid"], UUID)
            reply = crypto.unseal(
                self.client,
                self.server.public_key.hex(),
                parsed["payload"].decode("ascii"),
            )
            self.assertEqual(reply, "processed:ping")

    def test_invalid_encrypt_value_raises(self):
        self._write_env(encrypt=True)
        self.env.write_text(self.env.read_text() + "DEADDROP_ENCRYPT=maybe\n")
        with mock.patch.dict(os.environ, {}, clear=True):
            # load_dotenv does not override an existing env entry; clear it.
            os.environ.pop("DEADDROP_ENCRYPT", None)
        with mock.patch.dict(os.environ, {"DEADDROP_ENCRYPT": "maybe"}, clear=False):
            with self.assertRaises(ValueError):
                DeadDropServer(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                    debug=False,
                )

    def test_invalid_existing_key_is_not_replaced(self):
        bad = "z" * 64
        self.env.write_text(
            f"SERVER_PRIVATE_KEY={bad}\nCLIENT_PUBLIC_KEY={self.client.public_key.hex()}\n"
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                DeadDropServer(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                    debug=False,
                )
        self.assertIn(f"SERVER_PRIVATE_KEY={bad}", self.env.read_text())

    def test_corrupt_state_file_fails_closed(self):
        self.data_file.write_text("{not json")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                DeadDropServer(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                    debug=False,
                )

    def test_missing_client_key_raises_after_writing_server_keys(self):
        self._write_env(encrypt=True, client_pub="")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                DeadDropServer(
                    env_file=self.env,
                    config_file=self.config,
                    data_file=self.data_file,
                    debug=False,
                )
        text = self.env.read_text()
        self.assertIn(f"SERVER_PRIVATE_KEY={self.server.hex()}", text)
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
