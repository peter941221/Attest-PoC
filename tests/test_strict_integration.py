import asyncio
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from audit_harness.provider import CoverageEnvelope, ObservedCompletion
from inference_service.app import create_app
from proxy.app import create_proxy_app
from zro_attest.canonical import response_commitment
from zro_attest.manifest import build_merkle_root, sha256_file


class TestObserver:
    def __init__(self):
        self.complete = True
        self.dropped_events = 0
        self.disk_writes = 0
        self.active = 0
        self.max_active = 0
        self.delay = 0

    async def observe(self, completion, request_digest):
        self.active += 1
        self.max_active = max(self.active, self.max_active)
        try:
            await asyncio.sleep(self.delay)
            body = await completion()
            return ObservedCompletion(body, request_digest, response_commitment(body), "linux-request-v1", self.complete, self.dropped_events, {
                "persistent_disk_writes": self.disk_writes, "network_egress_total": 1,
                "network_egress_allowed": 1, "network_egress_violations": 0,
                "request_body_logged": False, "response_body_logged": False,
            }, CoverageEnvelope("observer-envelope-v2", "request-id", (100,), 1.0, 2.0, 0, 1, (), ("linux-request-v1",), "ebpf-co-re", 1, 0, "test", "test", "test", request_digest, response_commitment(body), (("request_start", 1), ("network_connect", 1)), "sha256:" + "0" * 64, 0, 0, 100, 1, "test-worker-v1", "kernel-inflight-v2", 0, True, syscall_abi_version="linux-syscall-v3", pending_mutations_at_end=0, network_isolation={"version":"private-loopback-v1", "namespace_inode":2, "host_namespace_inode":1, "interfaces":["lo"], "non_loopback_routes":0, "inherited_fds_closed":True}))
        finally:
            self.active -= 1


class StrictIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.model = self.root / "model"
        self.model.mkdir()
        (self.model / "weight.bin").write_bytes(b"model")
        digest = sha256_file(self.model / "weight.bin")
        self.model_manifest = self.root / "model.json"
        self.model_manifest.write_text(json.dumps({"manifest_version": "0.1.0", "model_source": "local://" + str(self.model), "merkle_root": "sha256:" + build_merkle_root([digest]), "files": [{"path": "weight.bin", "size_bytes": 5, "sha256": digest}]}), encoding="utf-8")
        self.runtime_manifest = self.root / "runtime.json"
        self.runtime_manifest.write_text(json.dumps({"manifest_version": "0.1.0", "engine": "sglang-test", "policy": {"allow_persistent_disk_write": False, "allow_unknown_network_egress": False, "allow_request_body_logging": False, "allow_response_body_logging": False}}), encoding="utf-8")
        sglang = FastAPI()
        @sglang.post("/v1/chat/completions")
        async def completion():
            return JSONResponse({"id": "model-response", "choices": [{"message": {"content": "bound answer"}}], "usage": {"score": 0.25}})
        self.sglang = httpx.AsyncClient(transport=httpx.ASGITransport(app=sglang), base_url="http://sglang")
        self.observer = TestObserver()
        proof_command = [sys.executable, "-c", "import json,sys; value=json.load(sys.stdin); print(json.dumps({**value,'bundle_version':'0.5.0','proof_system':'sp1','proof_system_version':'6.8.1','proof_status':'ready','proof_id':'proof-'+value['session_id']}))"]
        self.gateway_app = create_app(mode="strict", inference_backend="sglang", sglang_client=self.sglang, sglang_url="http://sglang", audit_provider=self.observer, model_manifest=str(self.model_manifest), runtime_manifest=str(self.runtime_manifest), proof_command=proof_command, trusted_collector_digest="sha256:" + "0" * 64, waiting_capacity=1)
        self.lifespan = self.gateway_app.router.lifespan_context(self.gateway_app)
        await self.lifespan.__aenter__()
        self.gateway = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway_app), base_url="http://gateway")
        trusted = {"model_manifest_digest": "sha256:" + hashlib.sha256(self.model_manifest.read_bytes()).hexdigest(), "runtime_manifest_digest": "sha256:" + hashlib.sha256(self.runtime_manifest.read_bytes()).hexdigest()}
        verify_command = [sys.executable, "-c", "import json,sys; value=json.load(sys.stdin); assert value['bundle_version']=='0.5.0'; print(json.dumps({'verified':True,'proof_id':value['proof_id']}))"]
        trusted["collector_binary_digest"] = "sha256:" + "0" * 64
        self.proxy_app = create_proxy_app(mode="strict", upstream_client=self.gateway, trusted=trusted, verifier_command=verify_command)
        self.proxy = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.proxy_app), base_url="http://proxy")
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}

    async def asyncTearDown(self):
        await self.lifespan.__aexit__(None, None, None)
        self.proxy_app.state.replay_guard.close()
        await self.proxy.aclose()
        await self.gateway.aclose()
        await self.sglang.aclose()
        self.temporary.cleanup()

    async def test_bound_response_crosses_async_adapter_and_strict_proxy(self):
        response = await self.proxy.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "44" * 32})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["x-zro-verification"], "verified")
        self.assertEqual(response.json()["choices"][0]["message"]["content"], "bound answer")
        self.assertEqual(self.observer.max_active, 1)

    async def test_observer_failure_never_publishes_a_bundle(self):
        self.observer.complete = False
        response = await self.gateway.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "55" * 32})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"], "OBSERVATION_UNKNOWN")
        self.assertEqual(self.gateway_app.state.attestations.bundles, {})

    async def test_same_request_nonce_is_not_reusable(self):
        options = {"json": self.payload, "headers": {"X-Zro-Nonce": "ab" * 32}}
        first = await self.proxy.post("/v1/chat/completions", **options)
        self.assertEqual(first.status_code, 200)
        replay = await self.proxy.post("/v1/chat/completions", **options)
        self.assertEqual(replay.status_code, 409)
        self.assertEqual(replay.json()["detail"], "NONCE_ALREADY_USED")
        self.assertNotIn("x-zro-verification", replay.headers)

    async def test_observed_disk_write_is_explicit_policy_rejection(self):
        self.observer.disk_writes = 1
        response = await self.gateway.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "66" * 32})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"], "POLICY_REJECTED")
        self.assertEqual(self.gateway_app.state.attestations.bundles, {})

    async def test_concurrent_requests_are_serial_and_health_is_responsive(self):
        self.observer.delay = 0.15
        first = asyncio.create_task(self.gateway.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "77" * 32}))
        await asyncio.sleep(0.05)
        second = asyncio.create_task(self.gateway.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "88" * 32}))
        health = await self.gateway.get("/health")
        self.assertEqual(health.status_code, 200)
        results = await asyncio.gather(first, second)
        self.assertEqual([result.status_code for result in results], [200, 200])
        self.assertEqual(self.observer.max_active, 1)

    async def test_cancelled_request_releases_slot_without_publishing(self):
        self.observer.delay = 30
        task = asyncio.create_task(self.gateway.post("/v1/chat/completions", json=self.payload, headers={"X-Zro-Nonce": "99" * 32}))
        for attempt in range(100):
            if self.observer.active:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(self.observer.active, 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.observer.active, 0)
        self.assertEqual(self.gateway_app.state.admission.pending, 0)
        self.assertEqual(self.gateway_app.state.attestations.bundles, {})
