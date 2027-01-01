import hashlib
import unittest

from nostr.key import PrivateKey

from deaddrop import nip44

SEC1 = bytes.fromhex("00" * 31 + "01")
SEC2 = bytes.fromhex("00" * 31 + "02")
CONV_KEY_HEX = "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
NONCE = bytes.fromhex("00" * 31 + "01")
VECTOR_PAYLOAD = (
    "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVk"
    "HyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
)


class TestNip44Vectors(unittest.TestCase):
    def setUp(self):
        self.k1 = PrivateKey(SEC1)
        self.k2 = PrivateKey(SEC2)

    def test_conversation_key_vector(self):
        key = nip44.get_conversation_key(self.k1, self.k2.public_key.hex())
        self.assertEqual(key.hex(), CONV_KEY_HEX)
        self.assertEqual(
            nip44.get_conversation_key(self.k2, self.k1.public_key.hex()), key
        )

    def test_inline_encrypt_vector(self):
        payload = nip44.encrypt("a", self.k1, self.k2.public_key.hex(), nonce=NONCE)
        self.assertEqual(payload, VECTOR_PAYLOAD)

    def test_inline_decrypt_vector(self):
        self.assertEqual(
            nip44.decrypt(VECTOR_PAYLOAD, self.k2, self.k1.public_key.hex()), "a"
        )

    def test_extended_prefix_checksum_vectors(self):
        vectors = [
            (
                65535,
                65536,
                "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
            ),
            (
                65536,
                65536,
                "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
            ),
            (
                65537,
                81920,
                "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
            ),
        ]
        for length, padded_len, expected_sha in vectors:
            with self.subTest(length=length):
                self.assertEqual(nip44.calc_padded_len(length), padded_len)
                payload = nip44.encrypt(
                    "a" * length, self.k1, self.k2.public_key.hex(), nonce=NONCE
                )
                self.assertEqual(
                    hashlib.sha256(payload.encode("ascii")).hexdigest(), expected_sha
                )
                self.assertEqual(
                    nip44.decrypt(payload, self.k2, self.k1.public_key.hex()),
                    "a" * length,
                )

    def test_padding_lengths(self):
        self.assertEqual(nip44.calc_padded_len(1), 32)
        self.assertEqual(nip44.calc_padded_len(32), 32)
        self.assertEqual(nip44.calc_padded_len(33), 64)
        self.assertEqual(nip44.calc_padded_len(64), 64)
        self.assertEqual(nip44.calc_padded_len(65), 96)
        self.assertEqual(nip44.calc_padded_len(256), 256)
        self.assertEqual(nip44.calc_padded_len(257), 320)
        with self.assertRaises(ValueError):
            nip44.calc_padded_len(0)


class TestNip44Validation(unittest.TestCase):
    def setUp(self):
        self.alice = PrivateKey()
        self.bob = PrivateKey()
        self.mallory = PrivateKey()

    def test_roundtrip_unicode_and_random_nonce(self):
        payload = nip44.encrypt("héllo 🌍", self.alice, self.bob.public_key.hex())
        self.assertNotEqual(payload, "héllo 🌍")
        self.assertEqual(
            nip44.decrypt(payload, self.bob, self.alice.public_key.hex()), "héllo 🌍"
        )

    def test_wrong_key_and_tamper_rejected(self):
        payload = nip44.encrypt("secret", self.alice, self.bob.public_key.hex())
        with self.assertRaises(nip44.Nip44Error):
            nip44.decrypt(payload, self.mallory, self.alice.public_key.hex())
        tampered = payload[:20] + ("A" if payload[20] != "A" else "B") + payload[21:]
        with self.assertRaises(nip44.Nip44Error):
            nip44.decrypt(tampered, self.bob, self.alice.public_key.hex())

    def test_malformed_payloads_rejected(self):
        for bad in [
            "",
            "#future",
            "not base64!",
            "A" * 131,
            "Ag" + "A" * 100,
        ]:
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    nip44.decrypt(bad, self.bob, self.alice.public_key.hex())

    def test_wrong_version_rejected(self):
        import base64

        raw = bytearray(base64.b64decode(nip44.encrypt("x", self.alice, self.bob.public_key.hex())))
        raw[0] = 1
        payload = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(nip44.Nip44Error):
            nip44.decrypt(payload, self.bob, self.alice.public_key.hex())

    def test_invalid_pubkey_rejected(self):
        with self.assertRaises(ValueError):
            nip44.get_conversation_key(self.alice, "short")
        with self.assertRaises(ValueError):
            nip44.get_conversation_key(self.alice, "zz" * 32)

    def test_empty_plaintext_rejected(self):
        with self.assertRaises(ValueError):
            nip44.encrypt("", self.alice, self.bob.public_key.hex())


if __name__ == "__main__":
    unittest.main()
