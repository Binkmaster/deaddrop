import unittest

from nostr.key import PrivateKey

from deaddrop import crypto


class TestCrypto(unittest.TestCase):
    def test_seal_unseal_roundtrip(self):
        alice = PrivateKey()
        bob = PrivateKey()
        for text in ("hello", "héllo 🌍", "x" * 2000):
            with self.subTest(text=text[:20]):
                sealed = crypto.seal(alice, bob.public_key.hex(), text)
                self.assertIsInstance(sealed, str)
                self.assertNotIn("hello", sealed)
                self.assertEqual(
                    crypto.unseal(bob, alice.public_key.hex(), sealed), text
                )

    def test_empty_plaintext_rejected(self):
        alice = PrivateKey()
        bob = PrivateKey()
        with self.assertRaises(ValueError):
            crypto.seal(alice, bob.public_key.hex(), "")

    def test_wrong_key_cannot_open(self):
        alice = PrivateKey()
        bob = PrivateKey()
        mallory = PrivateKey()
        sealed = crypto.seal(alice, bob.public_key.hex(), "secret")
        with self.assertRaises(Exception):
            crypto.unseal(mallory, alice.public_key.hex(), sealed)
        with self.assertRaises(Exception):
            crypto.unseal(bob, mallory.public_key.hex(), sealed)


if __name__ == "__main__":
    unittest.main()
