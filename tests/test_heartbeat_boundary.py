import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock

from audit_harness.rpc_provider import UnixCollectorProvider
from tests.observer_fixtures import complete_coverage


class HeartbeatBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_normal_completion_drains_pending_heartbeat_before_end(self):
        body = {"fixture": True}
        digest = "sha256:" + "1" * 64
        pending = asyncio.Event()
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        was_cancelled = []
        is_inflight = []
        calls = []

        class Provider(UnixCollectorProvider):
            async def _connect(self):
                return object(), writer

            async def _request(self, reader, stream, value):
                operation = value["operation"]
                calls.append(operation)
                if operation == "heartbeat" and calls.count("heartbeat") == 2:
                    is_inflight.append(True)
                    pending.set()
                    try:
                        await asyncio.sleep(0.05)
                    except asyncio.CancelledError:
                        was_cancelled.append(True)
                        raise
                    finally:
                        is_inflight.clear()
                if operation == "end":
                    if is_inflight:
                        raise AssertionError("END overlapped unread heartbeat response")
                    return {"ok": True, "coverage": complete_coverage(digest, body)}
                return {"ok": True}

        async def completion():
            await asyncio.wait_for(pending.wait(), timeout=2)
            return body

        observed = await Provider("/test/collector.sock", timeout_seconds=0.5).observe(completion, digest)
        self.assertFalse(was_cancelled, "successful completion must not cancel a partially read RPC")
        self.assertEqual(calls, ["begin", "heartbeat", "heartbeat", "end"])
        observed.require_complete(digest, expected_collector_digest="sha256:" + "0" * 64)
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()
