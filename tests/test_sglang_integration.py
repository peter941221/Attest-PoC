import unittest

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from inference_service.app import create_app


class SGLangIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sglang_app = FastAPI()

        @self.sglang_app.post("/v1/chat/completions")
        async def completions():
            return JSONResponse({
                "id": "sgl-test",
                "object": "chat.completion",
                "model": "real-test-model",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "response from SGLang"},
                    "finish_reason": "stop",
                }],
            })

        self.sglang_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.sglang_app),
            base_url="http://sglang",
        )
        self.service_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=create_app(
                    capacity=2,
                    mode="diagnostic",
                    inference_backend="sglang",
                    sglang_client=self.sglang_client,
                    sglang_url="http://sglang",
                )
            ),
            base_url="http://service",
        )

    async def asyncTearDown(self):
        await self.service_client.aclose()
        await self.sglang_client.aclose()

    async def test_sglang_response_is_attested_and_returned(self):
        payload = {
            "model": "zro-poc",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": False,
        }
        response = await self.service_client.post(
            "/v1/chat/completions",
            headers={"X-Zro-Nonce": "33" * 32},
            json=payload,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["choices"][0]["message"]["content"], "response from SGLang")
        self.assertEqual(response.json()["model"], "real-test-model")
        bundle = await self.service_client.get(response.headers["x-zro-proof-uri"])
        self.assertEqual(bundle.status_code, 200)

    async def test_sglang_streaming_is_rejected_before_upstream(self):
        payload = {
            "model": "zro-poc",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": True,
        }
        response = await self.service_client.post(
            "/v1/chat/completions",
            headers={"X-Zro-Nonce": "44" * 32},
            json=payload,
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
