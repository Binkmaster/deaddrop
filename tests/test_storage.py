import json
import os
import tempfile
import unittest
from pathlib import Path

from deaddrop import storage


class TestStorage(unittest.TestCase):
    def test_atomic_json_and_read(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sub" / "data.json"
            storage.atomic_write_json(path, {"a": 1})
            self.assertEqual(storage.read_json(path, {}), {"a": 1})
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(storage.read_json(Path(td) / "missing.json", {"x": 2}), {"x": 2})
            path.write_text("{corrupt")
            self.assertEqual(storage.read_json(path, {"x": 3}), {"x": 3})
            self.assertEqual([p.name for p in (Path(td) / "sub").iterdir()], ["data.json"])

    def test_upsert_env(self):
        with tempfile.TemporaryDirectory() as td:
            env = Path(td) / ".env"
            env.write_text("A=1\nB=2\n")
            os.chmod(env, 0o664)
            self.assertTrue(storage.upsert_env(env, "B", "3"))
            self.assertEqual(env.read_text(), "A=1\nB=3\n")
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            self.assertTrue(storage.upsert_env(env, "C", "4"))
            self.assertEqual(env.read_text(), "A=1\nB=3\nC=4\n")
            self.assertFalse(storage.upsert_env(env, "C", "4"))

    def test_json_store(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "d.json"
            store = storage.JsonStore(p, lambda: {"items": []})
            for i in range(7):
                store.append_capped(store.data["items"], i, cap=5)
            store.save()
            self.assertEqual(json.loads(p.read_text()), {"items": [2, 3, 4, 5, 6]})
            p.write_text("[1,2,3]")
            self.assertEqual(storage.JsonStore(p, dict).data, {})

    def test_relay_health_quarantine_expires_and_backs_off(self):
        data = {
            "bad_relays": ["wss://bad"],
            "relay_health": {
                "wss://bad": {"status": "bad", "reason": "old", "timestamp": 0}
            },
        }
        saved = []
        clock = {"now": 42}
        health = storage.RelayHealth(
            ["wss://a", "wss://bad"],
            data,
            save=lambda: saved.append(1),
            now=lambda: clock["now"],
            quarantine_seconds=900,
            max_quarantine_seconds=3600,
        )
        # Legacy bad entry expires once timestamp + quarantine passes.
        self.assertEqual(health.get_healthy_relays(), ["wss://a"])
        self.assertTrue(health.is_bad("wss://bad"))
        clock["now"] = 901
        self.assertFalse(health.is_bad("wss://bad"))
        self.assertEqual(health.get_healthy_relays(), ["wss://a", "wss://bad"])

        clock["now"] = 1000
        health.mark_relay_bad("wss://a", "connection refused")
        self.assertTrue(health.is_bad("wss://a"))
        self.assertEqual(data["relay_health"]["wss://a"]["timestamp"], 1000)
        self.assertEqual(data["relay_health"]["wss://a"]["until"], 1900)
        self.assertEqual(health.get_healthy_relays(), ["wss://bad"])

        # Quarantine expires automatically.
        clock["now"] = 1901
        self.assertFalse(health.is_bad("wss://a"))
        self.assertEqual(health.get_healthy_relays(), ["wss://a", "wss://bad"])

        # Second failure backs off exponentially (1800s).
        health.mark_relay_bad("wss://a", "again")
        entry = data["relay_health"]["wss://a"]
        self.assertEqual(entry["failures"], 2)
        self.assertEqual(entry["until"], 1901 + 1800)
        health.mark_relay_good("wss://a")
        self.assertEqual(data["relay_health"]["wss://a"]["status"], "good")
        self.assertNotIn("wss://a", data["bad_relays"])
        self.assertTrue(saved)

    def test_json_store_strict_fails_on_corrupt_state(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "state.json"
            p.write_text("{corrupt")
            with self.assertRaises(RuntimeError):
                storage.JsonStore(p, dict, strict=True)
            p.write_text("[1,2]")
            with self.assertRaises(RuntimeError):
                storage.JsonStore(p, dict, strict=True)

    def test_parse_bool_env_is_strict(self):
        self.assertTrue(storage.parse_bool_env("X", default=True, environ={}))
        self.assertTrue(storage.parse_bool_env("X", default=False, environ={"X": " True "}))
        self.assertFalse(storage.parse_bool_env("X", default=True, environ={"X": "off"}))
        for bad in ("yes please", "enabled", "tru", "maybe"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    storage.parse_bool_env("X", default=True, environ={"X": bad})

    def test_notice_is_bad(self):
        self.assertTrue(storage.notice_is_bad("rate limit exceeded"))
        self.assertTrue(storage.notice_is_bad("Auth required"))
        self.assertFalse(storage.notice_is_bad("welcome"))


if __name__ == "__main__":
    unittest.main()
