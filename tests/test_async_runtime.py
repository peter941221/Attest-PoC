import asyncio
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from zro_attest.proof_cli import ProofCliError, run_sp1_cli_async
from zro_attest.http import read_request
from zro_attest.runtime import AttestationStore, CapacityError, ReplayError, ReplayGuard, SerialGate


class AsyncProofTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_proof_does_not_block_event_loop(self):
        command = [sys.executable, "-c", "import time; time.sleep(.15); print('{}')"]
        task = asyncio.create_task(run_sp1_cli_async({}, command=command))
        await asyncio.sleep(0.02)
        self.assertFalse(task.done())
        self.assertEqual(await task, {})

    async def test_timeout_is_not_policy_rejection(self):
        command = [sys.executable, "-c", "import time; time.sleep(30)"]
        with self.assertRaises(ProofCliError) as raised:
            await run_sp1_cli_async({}, command=command, timeout=0.05)
        self.assertEqual(raised.exception.code, "TIMEOUT")

    async def test_policy_rejection_requires_specific_exit_and_structured_code(self):
        for exit_code, expected in ((1, "BACKEND_UNAVAILABLE"), (3, "POLICY_REJECTED")):
            command = [sys.executable, "-c", f"print('{{\"error_code\":\"POLICY_REJECTED\"}}'); raise SystemExit({exit_code})"]
            with self.subTest(exit_code=exit_code), self.assertRaises(ProofCliError) as raised:
                await run_sp1_cli_async({}, command=command)
            self.assertEqual(raised.exception.code, expected)

    async def test_raw_stderr_is_not_exposed(self):
        command = [sys.executable, "-c", "import sys; print('secret-request-body',file=sys.stderr); sys.exit(1)"]
        with self.assertRaises(ProofCliError) as raised:
            await run_sp1_cli_async({}, command=command)
        self.assertNotIn("secret-request-body", str(raised.exception))

    async def test_verifier_crash_is_not_a_valid_tamper_rejection(self):
        command = [sys.executable, "-c", "raise SystemExit(1)"]
        with self.assertRaises(ProofCliError) as raised:
            await run_sp1_cli_async({}, command=command, verify=True)
        self.assertEqual(raised.exception.code, "BACKEND_UNAVAILABLE")

    async def test_wrong_exit_code_cannot_claim_invalid_proof(self):
        command = [sys.executable, "-c", "print('{\"error_code\":\"INVALID_PROOF\"}'); raise SystemExit(1)"]
        with self.assertRaises(ProofCliError) as raised:
            await run_sp1_cli_async({}, command=command, verify=True)
        self.assertEqual(raised.exception.code, "BACKEND_UNAVAILABLE")

    async def test_stderr_capacity_is_bounded(self):
        command = [sys.executable, "-c", "import sys; sys.stderr.write('x'*1000000); print('{}')"]
        with self.assertRaisesRegex(ProofCliError, "capacity"):
            await run_sp1_cli_async({}, command=command)

    async def test_cancelled_proof_process_is_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            command = [sys.executable, "-c", f"import os,time; from pathlib import Path; Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(30)"]
            task = asyncio.create_task(run_sp1_cli_async({}, command=command))
            for attempt in range(100):
                if pid_file.exists():
                    break
                await asyncio.sleep(0.01)
            self.assertTrue(pid_file.exists())
            pid = int(pid_file.read_text())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            if os.name == "posix":
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
            else:
                self.assertTrue(task.cancelled())


class AdmissionTests(unittest.IsolatedAsyncioTestCase):
    async def test_stalled_request_body_has_a_deadline(self):
        class SlowRequest:
            async def stream(self):
                yield b'{"value":'
                await asyncio.sleep(30)
                yield b'1}'
        with self.assertRaises(TimeoutError):
            await read_request(SlowRequest(), timeout=0.01)

    async def test_full_queue_rejects_without_leaking_slot(self):
        gate = SerialGate(waiting_capacity=0)
        async with gate.slot():
            with self.assertRaises(CapacityError):
                async with gate.slot():
                    self.fail("Full queue admitted work")
        self.assertEqual(gate.pending, 0)

    async def test_cancelled_waiter_does_not_release_active_slot(self):
        gate = SerialGate(waiting_capacity=1)
        async def waiter():
            async with gate.slot():
                self.fail("Cancelled waiter ran")
        async with gate.slot():
            task = asyncio.create_task(waiter())
            await asyncio.sleep(0.01)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(gate.lock.locked())
            self.assertEqual(gate.pending, 1)
        self.assertEqual(gate.pending, 0)

    async def test_queue_timeout_does_not_leak_capacity(self):
        gate = SerialGate(waiting_capacity=1, wait_timeout=0.01)
        async with gate.slot():
            with self.assertRaises(TimeoutError):
                async with gate.slot():
                    self.fail("Timed out waiter ran")
            self.assertEqual(gate.pending, 1)


class StoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_nonce_registry_is_bounded_and_expires_actively(self):
        guard = ReplayGuard(capacity=1, lifetime=0.01)
        guard.claim("first")
        with self.assertRaises(ReplayError):
            guard.claim("first")
        with self.assertRaises(CapacityError):
            guard.claim("second")
        await asyncio.sleep(0.02)
        self.assertEqual(guard.timers, {})
        guard.claim("second")
        guard.close()
        self.assertEqual(guard.timers, {})

    async def test_expired_bundle_is_removed_without_new_request(self):
        store = AttestationStore(1)
        store.put({"proof_id": "proof-test", "expires_at": int(time.time()) + 1})
        await asyncio.sleep(1.05)
        self.assertEqual(store.bundles, {})
        self.assertEqual(store.timers, {})

    async def test_capacity_and_shutdown_clear_references(self):
        store = AttestationStore(1)
        store.put({"proof_id": "first", "expires_at": int(time.time()) + 30})
        with self.assertRaises(CapacityError):
            store.put({"proof_id": "second", "expires_at": int(time.time()) + 30})
        store.close()
        self.assertEqual(store.bundles, {})
        self.assertEqual(store.timers, {})
        self.assertEqual(store.total_bytes, 0)
        self.assertEqual(store.sizes, {})

    async def test_proof_cache_byte_budget_is_enforced(self):
        store = AttestationStore(128, max_bytes=32)
        with self.assertRaises(CapacityError):
            store.put({"proof_id": "too-large", "expires_at": int(time.time()) + 30, "proof_bytes": "x" * 32})
        self.assertEqual(store.total_bytes, 0)
        self.assertEqual(store.bundles, {})

    async def test_already_expired_bundle_is_never_published(self):
        store = AttestationStore(1)
        with self.assertRaises(ValueError):
            store.put({"proof_id": "expired", "expires_at": int(time.time())})
        self.assertEqual(store.bundles, {})
