from __future__ import annotations

import copy
import asyncio
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from inference_service.controlled_worker import SupervisedEngine, WorkerSettings, create_worker_app, load_settings, owns_loopback_listener, refresh_owned_identities, signal_owned_process
from tests.observer_fixtures import complete_coverage
from zro_attest.canonical import response_commitment
from zro_attest.network_isolation import validate_network_isolation


class NetworkIsolationTests(unittest.TestCase):
    def setUp(self):
        self.body = {"choices":[]}
        self.coverage = complete_coverage("request", self.body)
        self.isolation = self.coverage["network_isolation"]

    def test_private_loopback_metadata_round_trips_and_is_not_discarded(self):
        self.assertEqual(validate_network_isolation(self.isolation), self.isolation)
        self.assertEqual(CoverageEnvelope.from_dict(self.coverage).as_dict(), self.coverage)

    def test_incomplete_or_host_network_evidence_is_rejected(self):
        changes = ({"namespace_inode":1}, {"namespace_inode":True}, {"namespace_inode":0},
                   {"host_namespace_inode":None}, {"interfaces":["lo","eth0"]},
                   {"non_loopback_routes":1}, {"non_loopback_routes":False},
                   {"inherited_fds_closed":False}, {"inherited_fds_closed":1},
                   {"version":"host-network"}, {"extra":"ignored"})
        for changed in changes:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_network_isolation({**self.isolation, **changed})
        for field in self.isolation:
            value = copy.deepcopy(self.isolation)
            del value[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_network_isolation(value)

    def test_legacy_envelope_keeps_its_encoding_but_cannot_authorize_strict(self):
        del self.coverage["network_isolation"]
        envelope = CoverageEnvelope.from_dict(self.coverage)
        self.assertNotIn("network_isolation", envelope.as_dict())
        observation = ObservedCompletion(self.body, "request", response_commitment(self.body), "linux-request-v1", True, 0, {}, envelope)
        with self.assertRaisesRegex(ObservationError, "private network isolation"):
            observation.require_complete("request", expected_collector_digest=self.coverage["collector_binary_digest"])

    def test_namespace_evidence_changes_the_proof_bound_coverage_fingerprint(self):
        from zro_attest.audit_v5 import digest_coverage
        changed = copy.deepcopy(self.coverage)
        changed["network_isolation"]["namespace_inode"] = 3
        self.assertNotEqual(digest_coverage(self.coverage), digest_coverage(changed))

    def test_idle_writes_in_closed_gate_and_baseline_both_poison_availability(self):
        from scripts.run_linux_observer_matrix import validate_background_guard
        for reason in ("background_activity", "boundary_activity"):
            self.assertTrue(validate_background_guard("OBSERVATION_UNKNOWN", [reason], False))
            self.assertFalse(validate_background_guard("PASS", [reason], False))
            self.assertFalse(validate_background_guard("OBSERVATION_UNKNOWN", [reason], True))
        self.assertFalse(validate_background_guard("OBSERVATION_UNKNOWN", [], False))
        self.assertFalse(validate_background_guard("OBSERVATION_UNKNOWN", ["clock_regression"], False))


class WorkerSettingsTests(unittest.TestCase):
    def setUp(self):
        self.value = {"python_executable":"/opt/zro/venv/bin/python", "model_path":"/opt/zro/model", "worker_socket":"/run/zro-attest/worker.sock"}

    def test_argv_and_environment_cannot_enable_host_egress_or_body_logging(self):
        settings = WorkerSettings.from_dict({**self.value, "environment":{"CUDA_HOME":"/usr/local/cuda-13.0"}})
        command = settings.command()
        self.assertEqual(command[command.index("--host") + 1], "127.0.0.1")
        self.assertIn("--disable-radix-cache", command)
        self.assertNotIn("--log-requests", command)
        with patch.dict(os.environ, {"HTTPS_PROXY":"http://proxy.invalid", "SECRET_TOKEN":"not-forwarded"}):
            child_environment = settings.child_environment()
        self.assertNotIn("HTTPS_PROXY", child_environment)
        self.assertNotIn("SECRET_TOKEN", child_environment)
        self.assertEqual(child_environment["HF_HUB_OFFLINE"], "1")
        self.assertTrue(child_environment["HF_HOME"].startswith("/run/"))

    def test_compiler_caches_cannot_inherit_the_host_home(self):
        settings = WorkerSettings.from_dict(self.value)
        with patch.dict(os.environ, {"HOME":"/home/private", "TORCHINDUCTOR_CACHE_DIR":"/home/private/inductor", "TRITON_CACHE_DIR":"/home/private/triton"}):
            environment = settings.child_environment()
        self.assertEqual(environment["HOME"], "/run/zro-attest/engine-cache")
        self.assertEqual(environment["TORCHINDUCTOR_CACHE_DIR"], "/run/zro-attest/engine-cache/torch-inductor")
        self.assertEqual(environment["TRITON_CACHE_DIR"], "/run/zro-attest/engine-cache/triton")
        self.assertEqual(environment["PYTHONDONTWRITEBYTECODE"], "1")

    def test_the_frontend_suppresses_source_bytecode_writes(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, "-c", "import scripts.run_controlled_sglang,sys; assert sys.dont_write_bytecode"], capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_unsafe_configuration_is_rejected(self):
        for changed in ({"python_executable":"python"}, {"model_path":"relative"}, {"worker_socket":"/tmp/worker.sock"}, {"worker_socket":"/run/"+"a"*108}, {"port":True}, {"port":80}, {"startup_timeout":float("inf")}, {"request_timeout":0}, {"environment":{"HTTP_PROXY":"proxy"}}, {"environment":{"CUDA_HOME":1}}, {"host":"0.0.0.0"}, {"command":["sh","-c","unsafe"]}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                WorkerSettings.from_dict({**self.value, **changed})

    def test_writable_configuration_is_rejected_even_with_valid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.json"
            import json
            path.write_text(json.dumps(self.value), encoding="utf-8")
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                load_settings(path)

    def test_cleanup_history_drops_exited_and_reused_pids(self):
        def started(pid):
            if pid == 1:
                raise FileNotFoundError()
            return {2:999, 3:333, 4:444}[pid]
        with patch("inference_service.controlled_worker.process_tree", return_value={4}), patch("inference_service.controlled_worker.process_start_time", side_effect=started):
            self.assertEqual(refresh_owned_identities(4, {1:111, 2:222, 3:333}), {3:333, 4:444})

    def test_cleanup_identity_state_has_a_hard_capacity(self):
        with patch("inference_service.controlled_worker.process_tree", return_value=set(range(1,1026))), patch("inference_service.controlled_worker.process_start_time", return_value=1):
            with self.assertRaises(ValueError):
                refresh_owned_identities(1, {})

    def test_cleanup_never_signals_a_reused_pid(self):
        with patch("inference_service.controlled_worker.os.pidfd_open", return_value=42, create=True), patch("inference_service.controlled_worker.os.close") as close, patch("inference_service.controlled_worker.signal.pidfd_send_signal", create=True) as send, patch("inference_service.controlled_worker.process_start_time", return_value=999):
            signal_owned_process(17, 111, 15)
        send.assert_not_called()
        close.assert_called_once_with(42)


class ControlledWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.settings = WorkerSettings.from_dict({"python_executable":"/opt/venv/bin/python", "model_path":"/opt/model", "worker_socket":"/run/zro/worker.sock"})
        self.engine = SupervisedEngine(self.settings, {})

    async def asyncTearDown(self):
        await self.engine.close()

    async def test_streaming_and_concurrent_requests_never_reach_engine(self):
        with patch.object(self.engine, "require_ready"), patch("inference_service.controlled_worker.complete", new_callable=AsyncMock) as completion:
            with self.assertRaises(ValueError):
                await self.engine.finish({"stream":True})
            self.engine.busy = True
            with self.assertRaises(ValueError):
                await self.engine.finish({"stream":False})
            completion.assert_not_awaited()

    async def test_child_loss_after_completion_does_not_release_body(self):
        body = {"choices":[{"message":{"content":"not-released"}}]}
        with patch.object(self.engine, "require_ready", side_effect=[None, ValueError("child lost")]), patch("inference_service.controlled_worker.complete", new=AsyncMock(return_value=body)):
            with self.assertRaises(ValueError):
                await self.engine.finish({"messages":[]})
        self.assertFalse(self.engine.busy)

    async def test_http_failure_never_contains_inference_body_or_verified_marker(self):
        app = create_worker_app(self.engine)
        with patch.object(self.engine, "finish", new=AsyncMock(side_effect=ValueError("unavailable"))):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker") as client:
                response = await client.post("/v1/chat/completions", json={"messages":[]})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error":{"code":"ENGINE_UNAVAILABLE"}})
        self.assertNotIn("verified", str(response.headers))

    async def test_oversized_request_is_rejected_before_engine_invocation(self):
        app = create_worker_app(self.engine)
        with patch.object(self.engine, "finish", new_callable=AsyncMock) as completion:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker") as client:
                response = await client.post("/v1/chat/completions", content=b"x" * (2*1024*1024+1))
        self.assertEqual(response.status_code, 503)
        completion.assert_not_awaited()

    async def test_busy_front_end_rejects_before_buffering_another_body(self):
        entered = asyncio.Event()
        release = asyncio.Event()
        async def completion(payload):
            entered.set()
            await release.wait()
            return {"choices":[]}
        app = create_worker_app(self.engine)
        with patch.object(self.engine, "finish", new=completion):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker") as client:
                first = asyncio.create_task(client.post("/v1/chat/completions", json={"messages":[]}))
                await asyncio.wait_for(entered.wait(), timeout=2)
                try:
                    second = await client.post("/v1/chat/completions", content=b"not-json")
                    self.assertEqual(second.status_code, 503)
                    self.assertEqual(second.json()["error"]["code"], "ENGINE_BUSY")
                finally:
                    release.set()
                    response = await first
                self.assertEqual(response.status_code, 200)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "requires non-root Linux /proc ownership checks")
class ListenerOwnershipTests(unittest.TestCase):
    def test_managed_listener_is_found_and_foreign_namespace_is_rejected(self):
        code = "import ctypes,socket,time; assert ctypes.CDLL(None).prctl(38,1,0,0,0)==0; listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(); print(listener.getsockname()[1],flush=True); time.sleep(10)"
        child = subprocess.Popen([sys.executable,"-c",code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
        try:
            port = int(child.stdout.readline())
            inode = Path(f"/proc/{child.pid}/ns/net").stat().st_ino
            self.assertTrue(owns_loopback_listener(child.pid, port, inode))
            with self.assertRaises(ValueError):
                owns_loopback_listener(child.pid, port, inode + 1)
        finally:
            child.terminate()
            child.wait(timeout=5)
            child.stdout.close()

    def test_foreign_loopback_listener_is_not_accepted_as_child_readiness(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            child = subprocess.Popen([sys.executable,"-c","import ctypes,time; assert ctypes.CDLL(None).prctl(38,1,0,0,0)==0; print('ready',flush=True); time.sleep(10)"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
            try:
                self.assertEqual(child.stdout.readline().strip(), b"ready")
                inode = Path(f"/proc/{child.pid}/ns/net").stat().st_ino
                self.assertFalse(owns_loopback_listener(child.pid, listener.getsockname()[1], inode))
            finally:
                child.terminate()
                child.wait(timeout=5)
                child.stdout.close()
