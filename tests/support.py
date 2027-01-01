"""Small in-process NIP-01 relay used by test modules."""

import json

from websockets.asyncio.server import serve as ws_serve


class MiniRelay:
    def __init__(self):
        self.conns = []
        self.events = []
        self.server = None
        self.port = None

    async def start(self):
        self.server = await ws_serve(self._handler, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    @staticmethod
    def _matches(flt, ev):
        if "kinds" in flt and ev.get("kind") not in flt["kinds"]:
            return False
        authors = flt.get("authors")
        return not (authors and ev.get("pubkey") not in authors)

    async def _broadcast(self, ev):
        for conn in list(self.conns):
            for sub_id, flt in list(conn["subs"].items()):
                if self._matches(flt, ev):
                    try:
                        await conn["ws"].send(json.dumps(["EVENT", sub_id, ev]))
                    except Exception:  # noqa: BLE001
                        pass

    async def _handler(self, ws):
        conn = {"ws": ws, "subs": {}}
        self.conns.append(conn)
        try:
            async for raw in ws:
                try:
                    msg = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                if not isinstance(msg, list) or not msg:
                    continue
                if msg[0] == "REQ" and len(msg) >= 3 and isinstance(msg[2], dict):
                    sub_id, flt = msg[1], msg[2]
                    conn["subs"][sub_id] = flt
                    for ev in list(self.events):
                        if self._matches(flt, ev):
                            await ws.send(json.dumps(["EVENT", sub_id, ev]))
                    await ws.send(json.dumps(["EOSE", sub_id]))
                elif msg[0] == "EVENT" and len(msg) >= 2 and isinstance(msg[1], dict):
                    ev = msg[1]
                    self.events.append(ev)
                    await ws.send(json.dumps(["OK", ev.get("id"), True, ""]))
                    await self._broadcast(ev)
        finally:
            if conn in self.conns:
                self.conns.remove(conn)
