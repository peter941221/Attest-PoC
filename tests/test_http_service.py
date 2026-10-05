import unittest

import httpx

from inference_service.app import ATTESTATIONS, app
from proxy.verifier import verify_attestation_bundle


class HttpServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        ATTESTATIONS.clear()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_chat_response_and_attestation_form_a_verifiable_exchange(self):
        response = await self.client.post("/v1/chat/completions", json={"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}]})
        self.assertEqual(response.status_code, 200)
        bundle_response = await self.client.get(response.headers["x-zro-proof-uri"])
        self.assertEqual(bundle_response.status_code, 200)
        verify_attestation_bundle(response.headers, bundle_response.json(), self.trusted)

    async def test_unknown_attestation_is_not_available(self):
        response = await self.client.get("/zro/attestation/proof-missing")
        self.assertEqual(response.status_code, 404)