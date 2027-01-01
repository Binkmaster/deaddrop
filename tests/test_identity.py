import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nostr.key import PrivateKey

from deaddrop import identity


class TestIdentity(unittest.TestCase):
    def test_load_or_create_generates_once_and_persists_mode_600(self):
        with tempfile.TemporaryDirectory() as td:
            env = Path(td) / ".env"
            with mock.patch.dict(os.environ, {}, clear=True):
                key1 = identity.load_or_create_key(env, "CLIENT")
                text = env.read_text()
                self.assertIn(f"CLIENT_PRIVATE_KEY={key1.hex()}", text)
                self.assertIn(
                    f"CLIENT_PUBLIC_KEY={key1.public_key.hex()}", text
                )
                self.assertEqual(env.stat().st_mode & 0o777, 0o600)
                envv = {
                    "CLIENT_PRIVATE_KEY": key1.hex(),
                    "CLIENT_PUBLIC_KEY": key1.public_key.hex(),
                }
                key2 = identity.load_or_create_key(env, "CLIENT", environ=envv)
                self.assertEqual(key1.hex(), key2.hex())

    def test_invalid_existing_key_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as td:
            env = Path(td) / ".env"
            bad = "z" * 64
            env.write_text(f"SERVER_PRIVATE_KEY={bad}\n")
            with mock.patch.dict(os.environ, {"SERVER_PRIVATE_KEY": bad}, clear=True):
                with self.assertRaises(ValueError):
                    identity.load_or_create_key(env, "SERVER")
            self.assertIn(f"SERVER_PRIVATE_KEY={bad}", env.read_text())

    def test_require_pubkey(self):
        key = PrivateKey()
        env = {"PEER_PUBLIC_KEY": key.public_key.hex()}
        self.assertEqual(
            identity.require_pubkey("PEER", environ=env), key.public_key.hex()
        )
        for bad in ({}, {"PEER_PUBLIC_KEY": "short"}, {"PEER_PUBLIC_KEY": "z" * 64}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    identity.require_pubkey("PEER", environ=bad)


if __name__ == "__main__":
    unittest.main()
