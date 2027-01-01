import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nostr.key import PrivateKey

from deaddrop.client import DeadDropClient
from deaddrop.server import DeadDropServer
from support import MiniRelay


class TestEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.relay = MiniRelay()
        await self.relay.start()
        self.client_key = PrivateKey()
        self.server_key = PrivateKey()
        self.env = self.dir / ".env"
        self.env.write_text(
            "\n".join(
                [
                    f"CLIENT_PRIVATE_KEY={self.client_key.hex()}",
                    f"CLIENT_PUBLIC_KEY={self.client_key.public_key.hex()}",
                    f"SERVER_PRIVATE_KEY={self.server_key.hex()}",
                    f"SERVER_PUBLIC_KEY={self.server_key.public_key.hex()}",
                    "DEADDROP_DEBUG=false",
                    "DEADDROP_ENCRYPT=true",
                    "DEADDROP_RETAIN_REPLIES=false",
                ]
            )
            + "\n"
        )
        os.chmod(self.env, 0o600)
        self.config = self.dir / "config.json"
        self.config.write_text(
            json.dumps({"relays": [f"ws://127.0.0.1:{self.relay.port}"]})
        )
        self.server_data = self.dir / "server_data.json"
        self.client_data = self.dir / "client_data.json"

    async def asyncTearDown(self):
        await self.relay.stop()
        self.td.cleanup()

    async def test_encrypted_nip44_roundtrip_over_local_relay(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            server = DeadDropServer(
                env_file=self.env,
                config_file=self.config,
                data_file=self.server_data,
                handler=lambda payload, meta: f"echo:{payload}",
                debug=False,
            )
            client = DeadDropClient(
                debug=False,
                retries=1,
                timeout=5.0,
                env_file=self.env,
                config_file=self.config,
                data_file=self.client_data,
            )
        server_task = asyncio.create_task(server.run())
        try:
            deadline = asyncio.get_running_loop().time() + 5
            while asyncio.get_running_loop().time() < deadline:
                if self.relay.conns and all(c["subs"] for c in self.relay.conns):
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(self.relay.conns)

            reply = await asyncio.wait_for(
                asyncio.to_thread(client.send_text, "hello nip44", "msg-int-1"),
                timeout=15,
            )
            self.assertEqual(reply, "echo:hello nip44")
        finally:
            server_task.cancel()
            await asyncio.gather(server_task, return_exceptions=True)

        self.assertTrue(self.relay.events)
        for ev in self.relay.events:
            self.assertEqual(ev["kind"], 1)
            self.assertTrue(ev["content"].startswith("v1|"))
            self.assertNotIn("hello nip44", ev["content"])
            # NIP-44 payload marker appears only inside the decoded envelope,
            # not on the relay; plaintext must never leak.
            self.assertNotIn("echo:", ev["content"])
        stored_client = json.loads(self.client_data.read_text())
        self.assertIn("msg-int-1", stored_client["burned_requests"])
        self.assertIn("msg-int-1", stored_client["received_messages"])
        self.assertNotIn(
            "payload_b64", stored_client["received_messages"]["msg-int-1"]
        )
        stored_server = json.loads(self.server_data.read_text())
        self.assertIn("msg-int-1", stored_server["completed"])


if __name__ == "__main__":
    unittest.main()
