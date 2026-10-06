import unittest

import httpx

from inference_service.app import create_app
from proxy.verifier import check_mock_exchange
from zro_attest.binding import RequestContext


class HttpServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.app = create_app(capacity=1, mode="diagnostic")
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://test")
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_chat_response_and_attestation_form_a_bound_exchange(self):
        context = RequestContext.create(self.payload, policy_version="0.3.0")
        response = await self.client.post("/v1/chat/completions", headers={"X-Zro-Nonce": context.nonce}, json=self.payload)
        self.assertEqual(response.status_code, 200)
        bundle_response = await self.client.get(response.headers["x-zro-proof-uri"])
        self.assertEqual(bundle_response.status_code, 200)
        check_mock_exchange(response.headers, bundle_response.json(), self.trusted, context)

    async def test_nonce_is_required(self):
        response = await self.client.post("/v1/chat/completions", json=self.payload)
        self.assertEqual(response.status_code, 422)

    async def test_invalid_nonce_is_rejected(self):
        response = await self.client.post("/v1/chat/completions", headers={"X-Zro-Nonce": "bad"}, json=self.payload)
        self.assertEqual(response.status_code, 400)

    async def test_streaming_is_rejected(self):
        context = RequestContext.create({**self.payload, "stream": True}, policy_version="0.3.0")
        payload = {**self.payload, "stream": True}
        response = await self.client.post("/v1/chat/completions", headers={"X-Zro-Nonce": context.nonce}, json=payload)
        self.assertEqual(response.status_code, 400)
