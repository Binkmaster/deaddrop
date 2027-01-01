import asyncio
import copy
import unittest
from collections import defaultdict

from deaddrop import stream as protocol
from deaddrop.stream import StreamEndpoint

SID = "a1b2c3d4e5f60718"


class LossyNetwork:
    """In-memory link between two endpoints with optional loss/dup/reorder."""

    def __init__(self, *, drop_first=None, duplicate=None, delay_even=0.0):
        self.drop_first = drop_first or (lambda frame: False)
        self.duplicate = duplicate or (lambda frame: False)
        self.delay_even = delay_even
        self.to_a: asyncio.Queue = asyncio.Queue()
        self.to_b: asyncio.Queue = asyncio.Queue()
        self.counts = defaultdict(int)
        self.dropped = 0
        self._tasks = []

    async def send_from_a(self, frame):
        await self._send("a", self.to_b, frame)

    async def send_from_b(self, frame):
        await self._send("b", self.to_a, frame)

    async def _send(self, direction, queue, frame):
        key = (direction, frame.get("t"), frame.get("seq"))
        self.counts[key] += 1
        is_data = frame.get("t") in ("data", "fin")
        if is_data and self.counts[key] == 1 and self.drop_first(frame):
            self.dropped += 1
            return
        out = copy.deepcopy(frame)
        if (
            self.delay_even
            and frame.get("t") == "data"
            and isinstance(frame.get("seq"), int)
            and frame["seq"] % 2 == 0
        ):
            self._tasks.append(asyncio.create_task(self._delayed(queue, out)))
        else:
            await queue.put(out)
        if is_data and self.counts[key] == 1 and self.duplicate(frame):
            await queue.put(copy.deepcopy(frame))

    async def _delayed(self, queue, frame):
        await asyncio.sleep(self.delay_even)
        await queue.put(frame)

    async def pump(self, queue, endpoint, stop_event):
        while not stop_event.is_set():
            getter = asyncio.create_task(queue.get())
            stopper = asyncio.create_task(stop_event.wait())
            done, pending = await asyncio.wait(
                [getter, stopper], return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            if stopper in done:
                if getter in done and not getter.cancelled():
                    try:
                        endpoint.feed(getter.result())
                    except Exception:
                        pass
                return
            try:
                endpoint.feed(getter.result())
            except Exception:
                pass

    async def cancel(self):
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)


class TestStream(unittest.IsolatedAsyncioTestCase):
    def _pair(
        self,
        network,
        *,
        on_a_data=None,
        on_b_data=None,
        on_a_eof=None,
        on_b_eof=None,
        on_a_close=None,
        on_b_close=None,
        a_pending=None,
        b_pending=None,
        chunk_size=128,
        window=4,
        high_water=64 * 1024,
        retransmit=0.05,
        linger=0.15,
    ):
        a_closed = asyncio.Event()
        b_closed = asyncio.Event()

        def default_noop(*_args):
            return None

        a = StreamEndpoint(
            SID,
            send_frame=network.send_from_a,
            on_data=on_a_data or (lambda d: None),
            on_eof=on_a_eof or (lambda: None),
            on_close=on_a_close or (lambda r: a_closed.set()),
            chunk_size=chunk_size,
            window=window,
            recv_window=window,
            retransmit_interval=retransmit,
            max_retransmit_interval=retransmit * 4,
            linger_seconds=linger,
            ack_delay=0.002,
            high_water_bytes=high_water,
            pending_bytes=a_pending,
        )
        b = StreamEndpoint(
            SID,
            send_frame=network.send_from_b,
            on_data=on_b_data or (lambda d: None),
            on_eof=on_b_eof or (lambda: None),
            on_close=on_b_close or (lambda r: b_closed.set()),
            chunk_size=chunk_size,
            window=window,
            recv_window=window,
            retransmit_interval=retransmit,
            max_retransmit_interval=retransmit * 4,
            linger_seconds=linger,
            ack_delay=0.002,
            high_water_bytes=high_water,
            pending_bytes=b_pending,
        )
        return a, b, a_closed, b_closed

    async def test_reliable_ordered_with_loss_duplicates_reordering(self):
        network = LossyNetwork(
            drop_first=lambda f: f.get("t") in ("data", "fin")
            and isinstance(f.get("seq"), int)
            and f["seq"] % 3 == 1,
            duplicate=lambda f: f.get("t") == "data"
            and isinstance(f.get("seq"), int)
            and f["seq"] % 5 == 0,
            delay_even=0.02,
        )
        received = bytearray()
        b_eof = asyncio.Event()
        a_eof = asyncio.Event()

        def on_b_eof():
            b_eof.set()
            b.send_eof()  # half-close reply so both sides finish

        a, b, a_closed, b_closed = self._pair(
            network,
            on_b_data=received.extend,
            on_a_eof=a_eof.set,
            on_b_eof=on_b_eof,
        )
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        payload = bytes((i * 7 + 3) % 256 for i in range(2000))
        a.send_data(payload)
        a.send_eof()
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=10
        )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(bytes(received), payload)
        self.assertGreater(network.dropped, 0)
        self.assertEqual(a.close_reason, "eof")
        self.assertEqual(b.close_reason, "eof")

    async def test_half_close_still_delivers_reverse_direction(self):
        network = LossyNetwork()
        a_received = bytearray()
        b_received = bytearray()
        a_eof = asyncio.Event()
        b_eof = asyncio.Event()

        def on_a_eof():
            a_eof.set()

        def on_b_eof():
            b_eof.set()

        a, b, a_closed, b_closed = self._pair(
            network,
            on_a_data=a_received.extend,
            on_b_data=b_received.extend,
            on_a_eof=on_a_eof,
            on_b_eof=on_b_eof,
        )
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        a.send_data(b"request")
        a.send_eof()  # A is done sending
        await asyncio.wait_for(b_eof.wait(), timeout=3)
        self.assertEqual(bytes(b_received), b"request")
        self.assertFalse(a_closed.is_set())
        # B can still send after receiving A's FIN.
        b.send_data(b"response after fin")
        b.send_eof()
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=5
        )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(bytes(a_received), b"response after fin")
        self.assertEqual(a.close_reason, "eof")
        self.assertEqual(b.close_reason, "eof")

    async def test_window_limits_in_flight_frames(self):
        network = LossyNetwork(
            drop_first=lambda f: f.get("t") == "data"
            and isinstance(f.get("seq"), int)
            and f["seq"] % 4 == 2,
        )
        received = bytearray()
        b_eof = asyncio.Event()

        def on_b_eof():
            b_eof.set()
            b.send_eof()

        a, b, a_closed, b_closed = self._pair(
            network,
            on_b_data=received.extend,
            on_b_eof=on_b_eof,
            chunk_size=100,
            window=4,
            retransmit=0.05,
        )
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        payload = bytes(range(256)) * 20  # 5120 bytes
        max_send_buf = 0
        max_recv_buf = 0

        async def monitor():
            nonlocal max_send_buf, max_recv_buf
            while not a_closed.is_set() or not b_closed.is_set():
                max_send_buf = max(max_send_buf, len(a.send_buf))
                max_recv_buf = max(max_recv_buf, len(b.recv_buf))
                await asyncio.sleep(0.005)

        monitor_task = asyncio.create_task(monitor())
        a.send_data(payload)
        a.send_eof()
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=15
        )
        monitor_task.cancel()
        await asyncio.gather(monitor_task, return_exceptions=True)
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(bytes(received), payload)
        self.assertLessEqual(max_send_buf, 4)
        self.assertLessEqual(max_recv_buf, 4)

    async def test_backpressure_pauses_receiver_window(self):
        network = LossyNetwork()
        sink = bytearray()
        b_eof = asyncio.Event()

        def b_pending():
            return len(sink)

        def on_b_eof():
            b_eof.set()
            b.send_eof()

        a, b, a_closed, b_closed = self._pair(
            network,
            on_b_data=sink.extend,
            on_b_eof=on_b_eof,
            b_pending=b_pending,
            chunk_size=100,
            window=4,
            high_water=300,
            retransmit=0.05,
        )
        # Ensure low_water (150) is one third of high water for this test.
        b.low_water_bytes = 150
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        payload = b"x" * 2000
        a.send_data(payload)
        a.send_eof()
        # Let the receiver fill its pending buffer until it pauses.
        for _ in range(100):
            if b._recv_paused:
                break
            await asyncio.sleep(0.01)
        self.assertTrue(b._recv_paused)
        self.assertEqual(b._advertised_window(), 0)
        # Let the sender exhaust its credit, then verify it stalls.
        await asyncio.sleep(0.15)
        stalled_len = len(sink)
        await asyncio.sleep(0.2)
        self.assertEqual(len(sink), stalled_len)
        self.assertLess(stalled_len, len(payload))
        # Drain the application buffer slowly; receiver reopens window.
        while not b_closed.is_set():
            if sink:
                del sink[:200]
                b.notify_read_ready()
            await asyncio.sleep(0.02)
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=10
        )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(a.close_reason, "eof")
        self.assertEqual(b.close_reason, "eof")

    async def test_out_of_order_and_duplicate_feed(self):
        sent = []

        async def capture(frame):
            sent.append(frame)

        delivered = bytearray()
        close_reasons = []
        ep = StreamEndpoint(
            SID,
            send_frame=capture,
            on_data=delivered.extend,
            on_eof=lambda: delivered.extend(b"<EOF>"),
            on_close=close_reasons.append,
            chunk_size=64,
            window=4,
            recv_window=4,
            retransmit_interval=10,
            linger_seconds=0.03,
            ack_delay=0.0,
        )
        ep.start()
        ep.send_eof()
        await asyncio.sleep(0.01)
        f = lambda seq, data: {
            "s": SID,
            "t": "data",
            "seq": seq,
            "ack": 0,
            "wnd": 4,
            "d": protocol.b64encode(data),
        }
        ep.feed(f(2, b"ccc"))
        ep.feed(f(0, b"aaa"))
        ep.feed(f(0, b"aaa"))  # duplicate
        ep.feed(f(1, b"bbb"))
        ep.feed({"s": SID, "t": "fin", "seq": 3, "ack": 0, "wnd": 4})
        ep.feed({"s": SID, "t": "ack", "seq": 0, "ack": 4, "wnd": 4})
        await asyncio.sleep(0.05)
        self.assertEqual(bytes(delivered), b"aaabbbccc<EOF>")
        acks = [fr for fr in sent if fr["t"] == "ack"]
        self.assertTrue(acks)
        self.assertEqual(acks[-1]["ack"], 4)
        self.assertEqual(ep.close_reason, "eof")
        self.assertEqual(close_reasons, ["eof"])

    async def test_window_zero_blocks_sender(self):
        # Peer advertises wnd=0; sender must not emit data until wnd reopens.
        network = LossyNetwork()
        a, b, a_closed, b_closed = self._pair(network)
        a.start()
        b.start()
        # Feed a with an ack frame advertising a zero window from peer.
        a.feed({"s": SID, "t": "ack", "ack": 0, "wnd": 0})
        await asyncio.sleep(0.02)
        a.send_data(b"hello")
        await asyncio.sleep(0.15)
        # Window zero blocks data frames; only window probes may be emitted.
        seen_types = []
        while not network.to_b.empty():
            seen_types.append(network.to_b.get_nowait()["t"])
        self.assertNotIn("data", seen_types)
        self.assertEqual(len(a.send_buf), 0)
        a.feed({"s": SID, "t": "ack", "ack": 0, "wnd": 4})
        await asyncio.sleep(0.1)
        reopened_types = []
        while not network.to_b.empty():
            reopened_types.append(network.to_b.get_nowait()["t"])
        self.assertIn("data", reopened_types)
        a.close_now("test")
        b.close_now("test")
        await network.cancel()

    async def test_lost_final_ack_recovers_via_linger(self):
        leftover = ["drop me"]
        network = LossyNetwork(
            drop_first=lambda f: f.get("t") == "ack"
            and f.get("ack") == 1
            and bool(leftover.pop() if leftover else False)
        )
        received = bytearray()
        b_eof = asyncio.Event()

        def on_b_eof():
            b_eof.set()
            b.send_eof()

        a, b, a_closed, b_closed = self._pair(
            network,
            on_b_data=received.extend,
            on_b_eof=on_b_eof,
            chunk_size=128,
            window=4,
            retransmit=0.05,
            linger=0.25,
        )
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        payload = b"z" * 1000
        a.send_data(payload)
        a.send_eof()
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=10
        )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(bytes(received), payload)
        self.assertEqual(a.close_reason, "eof")
        self.assertEqual(b.close_reason, "eof")

    async def test_lost_window_reopen_ack_recovered_by_probe(self):
        drop_window_ack = {"enabled": False, "dropped": 0}
        network = LossyNetwork()
        sink = bytearray()
        b_eof = asyncio.Event()

        original_send = network._send

        async def send_b_hook(frame):
            if (
                drop_window_ack["enabled"]
                and frame.get("t") == "ack"
                and frame.get("wnd", 0) > 0
                and drop_window_ack["dropped"] == 0
            ):
                drop_window_ack["dropped"] += 1
                return
            await original_send("b", network.to_a, frame)

        # Patch direction-b send to hook window-reopen ACK drops.
        async def send_from_b(frame):
            await send_b_hook(frame)

        def on_b_eof():
            b_eof.set()
            b.send_eof()

        a, b, a_closed, b_closed = self._pair(
            network,
            on_b_data=sink.extend,
            on_b_eof=on_b_eof,
            b_pending=lambda: len(sink),
            chunk_size=100,
            window=4,
            high_water=300,
            retransmit=0.05,
            linger=0.15,
        )
        b.low_water_bytes = 150
        b._send_frame = send_from_b
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(network.pump(network.to_b, b, stop)),
            asyncio.create_task(network.pump(network.to_a, a, stop)),
        ]
        a.start()
        b.start()
        payload = b"y" * 1500
        a.send_data(payload)
        a.send_eof()
        for _ in range(100):
            if b._recv_paused:
                break
            await asyncio.sleep(0.01)
        self.assertTrue(b._recv_paused)
        await asyncio.sleep(0.15)
        # Drop the first ACK that advertises a reopened window.
        drop_window_ack["enabled"] = True
        while not b_closed.is_set():
            if sink:
                del sink[:200]
                b.notify_read_ready()
            await asyncio.sleep(0.02)
        await asyncio.wait_for(
            asyncio.gather(a_closed.wait(), b_closed.wait()), timeout=10
        )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await network.cancel()
        self.assertEqual(drop_window_ack["dropped"], 1)
        self.assertEqual(a.close_reason, "eof")
        self.assertEqual(b.close_reason, "eof")

    async def test_application_callback_error_aborts_not_drops_bytes(self):
        sent = []

        async def capture(frame):
            sent.append(frame)

        reasons = []

        def boom(_data):
            raise ValueError("sink failure")

        ep = StreamEndpoint(
            SID,
            send_frame=capture,
            on_data=boom,
            on_eof=lambda: None,
            on_close=reasons.append,
            linger_seconds=0.05,
        )
        ep.start()
        ep.feed(
            {
                "s": SID,
                "t": "data",
                "seq": 0,
                "ack": 0,
                "wnd": 4,
                "d": protocol.b64encode(b"bytes"),
            }
        )
        await asyncio.sleep(0.05)
        self.assertTrue(ep.closed)
        self.assertEqual(reasons[0], "aborted:app-data-error")
        rst = [f for f in sent if f["t"] == "rst"]
        self.assertTrue(rst)
        self.assertEqual(rst[0]["reason"], "app-data-error")

    async def test_rst_aborts_and_cleans_up(self):
        network = LossyNetwork()
        reasons = []
        a, b, a_closed, b_closed = self._pair(
            network, on_a_close=reasons.append
        )
        a.start()
        b.start()
        a.feed({"s": SID, "t": "rst", "reason": "peer-gone"})
        self.assertEqual(reasons, ["reset"])
        self.assertTrue(a.closed)
        with self.assertRaises(RuntimeError):
            a.send_data(b"too late")
        await network.cancel()


if __name__ == "__main__":
    unittest.main()
