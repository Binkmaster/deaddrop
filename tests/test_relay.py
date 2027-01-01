import asyncio
import json
import time
import unittest

from nostr.event import Event
from nostr.key import PrivateKey
from websockets.asyncio.server import serve as ws_serve

from deaddrop.relay import RelayPool


from support import MiniRelay


def signed_event(priv: PrivateKey, content: str, created_at=None) -> Event:
    ev = Event(
        content=content,
        public_key=priv.public_key.hex(),
        created_at=int(created_at if created_at is not None else time.time()),
        kind=1,
        tags=[],
    )
    priv.sign_event(ev)
    return ev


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


class TestRelayPool(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.relay = MiniRelay()
        await self.relay.start()
        self.alice = PrivateKey()
        self.bob = PrivateKey()

    async def asyncTearDown(self):
        await self.relay.stop()

    async def _wait_for(self, predicate, timeout=5.0):
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.02)
        return False

    async def test_subscribe_publish_and_ok_summary(self):
        received = []

        async def on_event(ev, relay_url=None):
            received.append((ev, relay_url))

        pool = RelayPool(
            [f"ws://127.0.0.1:{self.relay.port}"],
            on_event=on_event,
            subscribe_filter=lambda: {
                "kinds": [1],
                "authors": [self.alice.public_key.hex()],
                "since": int(time.time()) - 60,
                "limit": 50,
            },
            require_author=self.alice.public_key.hex(),
            verify_events=True,
            name="test-receiver",
        )
        await pool.start()
        try:
            self.assertTrue(await pool.wait_ready(timeout=3))
            ev = signed_event(self.alice, "hello world")
            summary = await pool.publish(ev, wait_ok_timeout=2.0)
            self.assertEqual(
                summary["confirmed"], [f"ws://127.0.0.1:{self.relay.port}"]
            )
            self.assertTrue(await self._wait_for(lambda: len(received) == 1))
            self.assertEqual(received[0][0]["content"], "hello world")
            self.assertEqual(received[0][1], f"ws://127.0.0.1:{self.relay.port}")
        finally:
            await pool.stop()

    async def test_forged_and_wrong_author_events_are_dropped(self):
        received = []

        async def on_event(ev):
            received.append(ev)

        pool = RelayPool(
            [f"ws://127.0.0.1:{self.relay.port}"],
            on_event=on_event,
            subscribe_filter=lambda: {
                "kinds": [1],
                "authors": [self.alice.public_key.hex()],
                "since": int(time.time()) - 60,
            },
            require_author=self.alice.public_key.hex(),
            verify_events=True,
            name="test-verify",
        )
        await pool.start()
        try:
            self.assertTrue(await pool.wait_ready(timeout=3))
            good = signed_event(self.alice, "good")
            forged = signed_event(self.bob, "forged")
            # Tamper content after signing (invalid sig/id).
            tampered = to_dict(signed_event(self.alice, "tampered"))
            tampered["content"] = "tampered!"
            self.assertTrue(
                await pool._handle_event(to_dict(forged), "ws://x")
                is None
            )
            await pool._handle_event(to_dict(good), "ws://x")
            await pool._handle_event(tampered, "ws://x")
            await pool._handle_event(to_dict(good), "ws://x")  # duplicate
            self.assertEqual([ev["content"] for ev in received], ["good"])
        finally:
            await pool.stop()

    async def test_two_relays_deduplicate_event_ids(self):
        relay2 = MiniRelay()
        await relay2.start()
        received = []

        async def on_event(ev):
            received.append(ev)

        pool = RelayPool(
            [f"ws://127.0.0.1:{self.relay.port}", f"ws://127.0.0.1:{relay2.port}"],
            on_event=on_event,
            subscribe_filter=lambda: {
                "kinds": [1],
                "authors": [self.alice.public_key.hex()],
                "since": int(time.time()) - 60,
            },
            require_author=self.alice.public_key.hex(),
            name="test-dedupe",
        )
        await pool.start()
        try:
            self.assertTrue(await pool.wait_ready(timeout=3, min_links=2))
            ev = signed_event(self.alice, "once")
            await pool.publish(ev)
            self.assertTrue(await self._wait_for(lambda: len(received) >= 1))
            await asyncio.sleep(0.2)
            self.assertEqual(len(received), 1)
        finally:
            await pool.stop()
            await relay2.stop()


if __name__ == "__main__":
    unittest.main()
