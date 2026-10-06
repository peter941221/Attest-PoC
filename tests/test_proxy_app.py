import unittest

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from inference_service.service import build_mock_exchange
from proxy.app import create_proxy_app
from zro_attest.binding import request_commitment


class ProxyAppTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.upstream_app = FastAPI()
        self.bundle = {}
        self.tamper_bundle = False

        @self.upstream_app.post("/v1/chat/completions")
        async def upstream_chat(request: Request):
            payload = await request.json()
            nonce = request.headers["x-zro-nonce"]
            headers, body, bundle = build_mock_exchange("sha256:model", "sha256:runtime", payload, nonce)
            self.bundle = bundle
            if self.tamper_bundle:
                self.bundle["audit_summary"]["persistent_disk_writes"] = 1
            return JSONResponse(content=body, headers=headers)

        @self.upstream_app.get("/zro/attestation/{proof_id}")
        async def upstream_attestation(proof_id: str):
            return self.bundle

        self.upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.upstream_app), base_url="http://upstream")
        self.proxy = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_proxy_app(upstream_client=self.upstream, mode="diagnostic")),
            base_url="http://proxy",
        )

    async def asyncTearDown(self):
        await self.proxy.aclose()
        await self.upstream.aclose()

    async def test_proxy_releases_response_after_mock_diagnostic_verification(self):
        nonce = "11" * 32
        response = await self.proxy.post("/v1/chat/completions", headers={"X-Zro-Nonce": nonce}, json=self.payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["x-zro-verification"], "diagnostic")
        self.assertEqual(response.json()["choices"][0]["message"]["content"], "Hello from Zro PoC.")

    async def test_proxy_blocks_tampered_bundle(self):
        nonce = "22" * 32
        response = await self.proxy.post("/v1/chat/completions", headers={"X-Zro-Nonce": nonce}, json=self.payload)
        self.assertEqual(response.status_code, 200)
        self.tamper_bundle = True
        blocked = await self.proxy.post("/v1/chat/completions", headers={"X-Zro-Nonce": nonce}, json=self.payload)
        self.assertEqual(blocked.status_code, 502)

    async def test_proxy_rejects_missing_nonce_before_upstream(self):
        response = await self.proxy.post("/v1/chat/completions", json=self.payload)
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
