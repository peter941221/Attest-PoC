from __future__ import annotations

import os
from typing import Any, Mapping

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from proxy.verifier import VerificationError, check_mock_exchange, check_sp1_exchange
from zro_attest.binding import RequestContext, request_commitment, validate_nonce


def create_proxy_app(
    *,
    upstream_client: httpx.AsyncClient | None = None,
    upstream_url: str | None = None,
    trusted: Mapping[str, str] | None = None,
    verifier_command: list[str] | None = None,
) -> FastAPI:
    """Create a fail-closed proxy that verifies before releasing response data."""
    base_url = upstream_url or os.environ.get("ZRO_UPSTREAM_URL", "http://127.0.0.1:8000")
    upstream_timeout = float(os.environ.get("ZRO_UPSTREAM_TIMEOUT_SECONDS", "900"))
    if upstream_timeout <= 0:
        raise ValueError("ZRO_UPSTREAM_TIMEOUT_SECONDS must be positive")
    trusted_digests = dict(trusted or {
        "model_manifest_digest": os.environ.get("ZRO_TRUSTED_MODEL_DIGEST", "sha256:model"),
        "runtime_manifest_digest": os.environ.get("ZRO_TRUSTED_RUNTIME_DIGEST", "sha256:runtime"),
    })
    app = FastAPI(title="Zro Attest Proxy", version="0.3.0")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "verification": "fail-closed"}

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        nonce = request.headers.get("x-zro-nonce")
        try:
            validate_nonce(nonce)
        except (TypeError, ValueError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        expected = RequestContext(nonce, request_commitment(payload, nonce))
        client = upstream_client
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(base_url=base_url, timeout=upstream_timeout, trust_env=False)
        try:
            try:
                upstream_response = await client.post("/v1/chat/completions", json=payload, headers={"X-Zro-Nonce": nonce})
            except httpx.HTTPError as error:
                raise HTTPException(status_code=503, detail="Upstream inference request unavailable") from error
            if upstream_response.status_code != 200:
                raise HTTPException(status_code=upstream_response.status_code, detail="Upstream inference request failed")
            proof_uri = upstream_response.headers.get("x-zro-proof-uri")
            if not proof_uri:
                raise HTTPException(status_code=502, detail="Missing proof URI")
            try:
                bundle_response = await client.get(proof_uri)
            except httpx.HTTPError as error:
                raise HTTPException(status_code=503, detail="Attestation bundle unavailable") from error
            if bundle_response.status_code != 200:
                raise HTTPException(status_code=502, detail="Attestation bundle unavailable")
            bundle = bundle_response.json()
            proof_system = upstream_response.headers.get("x-zro-proof-system")
            if proof_system == "sp1":
                check_sp1_exchange(upstream_response.headers, bundle, trusted_digests, expected, verifier_command=verifier_command)
            elif proof_system == "poc-mock":
                check_mock_exchange(upstream_response.headers, bundle, trusted_digests, expected)
            else:
                raise VerificationError("Unsupported proof system")
            return JSONResponse(content=upstream_response.json(), headers={
                "X-Zro-Verification": "verified",
                "X-Zro-Proof-Id": upstream_response.headers["x-zro-proof-id"],
                "X-Zro-Proof-System": proof_system,
            })
        except VerificationError as error:
            raise HTTPException(status_code=502, detail="Attestation verification failed") from error
        finally:
            if owns_client:
                await client.aclose()

    return app


app = create_proxy_app()
