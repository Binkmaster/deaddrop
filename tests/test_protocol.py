import unittest

from deaddrop import protocol

UUID = "00000000-0000-4000-8000-000000000001"
KEY = "t8WvEnnQJOCq"


class TestEnvelope(unittest.TestCase):
    def test_roundtrip_bytes_and_text(self):
        for payload in (b"hello", "héllo 🌍", b"\x00\x01\xff"):
            with self.subTest(payload=payload):
                content = protocol.build_message(UUID, KEY, payload)
                self.assertTrue(content.startswith("v1|"))
                parsed = protocol.parse_message(content)
                self.assertIsNotNone(parsed)
                expected = payload.encode() if isinstance(payload, str) else payload
                self.assertEqual(parsed["payload"], expected)
                self.assertEqual(parsed["user_uuid"], UUID)
                self.assertEqual(parsed["short_key"], KEY)

    def test_empty_payload_allowed(self):
        content = protocol.build_message(UUID, KEY, "")
        parsed = protocol.parse_message(content)
        self.assertEqual(parsed["payload"], b"")

    def test_invalid_messages(self):
        good_b64 = protocol.b64encode(b"hi")
        for bad in [
            "",
            "a|b",
            f"{UUID}|{KEY}",
            f"v1|{UUID}|{KEY}|{good_b64}|extra",
            f"v2|{UUID}|{KEY}|{good_b64}",
            f"{UUID}|{KEY}|{good_b64}",
            f"v1|{UUID}||{good_b64}",
            f"v1|{UUID}|short|{good_b64}",
            f"v1|bad uuid|{KEY}|{good_b64}",
            f"v1|{UUID}|{KEY}|not valid b64!",
            "v1|" + "x" * 20000 + f"|{KEY}|{good_b64}",
            None,
            123,
        ]:
            with self.subTest(bad=str(bad)[:40]):
                self.assertIsNone(protocol.parse_message(bad))

    def test_payload_size_limit(self):
        with self.assertRaises(ValueError):
            protocol.build_message(UUID, KEY, b"x" * (protocol.MAX_PAYLOAD_BYTES + 1))
        with self.assertRaises(TypeError):
            protocol.build_message(UUID, KEY, 123)

    def test_builder_rejects_bad_ids(self):
        with self.assertRaises(ValueError):
            protocol.build_message("bad id", KEY, b"hi")
        with self.assertRaises(ValueError):
            protocol.build_message(UUID, "short", b"hi")


class TestValidation(unittest.TestCase):
    def test_message_fresh(self):
        now = 1_000_000
        self.assertTrue(protocol.message_fresh(now - 10, now=now))
        self.assertTrue(protocol.message_fresh(now + 100, now=now))
        self.assertFalse(protocol.message_fresh(now - 7201, now=now))
        self.assertFalse(protocol.message_fresh(now + 301, now=now))
        self.assertFalse(protocol.message_fresh(0, now=now))
        self.assertFalse(protocol.message_fresh(None, now=now))
        self.assertFalse(protocol.message_fresh(True, now=now))

    def test_match_reply(self):
        now = 1_000_000
        content = protocol.build_message(UUID, KEY, "reply payload")
        result = protocol.match_reply(
            content,
            expected_uuid=UUID,
            expected_short_key=KEY,
            created_at=now - 5,
            now=now,
        )
        self.assertEqual(result, b"reply payload")
        for text, kwargs in [
            (content, {"expected_uuid": "other"}),
            (content, {"expected_short_key": "ZZZZZZZZZZZZ"}),
            (content, {"created_at": now - 301}),
            (content, {"created_at": now + 301}),
            ("not-an-envelope", {}),
        ]:
            base = dict(
                expected_uuid=UUID,
                expected_short_key=KEY,
                created_at=now - 5,
                now=now,
            )
            base.update(kwargs)
            with self.subTest(kwargs=kwargs):
                self.assertIsNone(protocol.match_reply(text, **base))

    def test_reply_event_links(self):
        ev = {"tags": [["e", "req1"], ["p", "x"]]}
        self.assertTrue(protocol.reply_event_links(ev, "req1"))
        self.assertFalse(protocol.reply_event_links(ev, "req2"))
        self.assertFalse(protocol.reply_event_links({}, "req1"))
        self.assertFalse(protocol.reply_event_links({"tags": [["e"]]}, "req1"))


if __name__ == "__main__":
    unittest.main()
