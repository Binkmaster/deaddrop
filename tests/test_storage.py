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

    def test_relay_health(self):
        data = {"bad_relays": ["wss://bad"], "relay_health": {}}
        saved = []
        health = storage.RelayHealth(
            ["wss://a", "wss://bad"], data, save=lambda: saved.append(1), now=lambda: 42
        )
        self.assertEqual(health.get_healthy_relays(), ["wss://a"])
        health.mark_relay_bad("wss://a", "connection refused")
        self.assertEqual(health.get_healthy_relays(), ["wss://a", "wss://bad"])
        self.assertEqual(data["relay_health"]["wss://a"]["timestamp"], 42)
        health.mark_relay_good("wss://bad")
        self.assertEqual(health.get_healthy_relays(), ["wss://bad"])
        self.assertEqual(data["bad_relays"], ["wss://a"])
        self.assertTrue(saved)

    def test_notice_is_bad(self):
        self.assertTrue(storage.notice_is_bad("rate limit exceeded"))
        self.assertTrue(storage.notice_is_bad("Auth required"))
        self.assertFalse(storage.notice_is_bad("welcome"))


if __name__ == "__main__":
    unittest.main()
