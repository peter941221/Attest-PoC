from __future__ import annotations

import os
import time
from typing import Annotated, Any

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from inference_service.service import build_mock_exchange, build_sp1_exchange
from inference_service.sglang_client import SGLangError, complete as sglang_complete
from zro_attest.binding import validate_nonce
from zro_attest.proof_cli import ProofCliError


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(pattern=r"^(system|user|assistant)$")
    content: str = Field(min_length=1, max_length=16384)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(pattern=r"^zro-poc$")
    messages: list[Message] = Field(min_length=1, max_length=64)
    stream: bool = False


def create_app(
    *,
    capacity: int = 128,
    inference_backend: str | None = None,
    sglang_client: httpx.AsyncClient | None = None,
    sglang_url: str | None = None,
) -> FastAPI:
    if capacity < 1:
        raise ValueError("Attestation capacity must be positive")
    proof_backend = os.environ.get("ZRO_PROOF_BACKEND", "mock")
    selected_inference_backend = inference_backend or os.environ.get("ZRO_INFERENCE_BACKEND", "mock")
    if selected_inference_backend not in {"mock", "sglang"}:
        raise ValueError("ZRO_INFERENCE_BACKEND must be mock or sglang")
    if proof_backend not in {"mock", "sp1"}:
        raise ValueError("ZRO_PROOF_BACKEND must be mock or sp1")
    service = FastAPI(title="Zro Attest Inference Service", version="0.3.0")
    attestations: dict[str, dict[str, Any]] = {}

    def prune() -> None:
        expired = [
            key
            for key, bundle in attestations.items()
            if bundle.get("expires_at", bundle.get("audit_summary", {}).get("expires_at", 0)) <= int(time.time())
        ]
        for key in expired:
            del attestations[key]

    @service.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "proof_system": "sp1" if proof_backend == "sp1" else "poc-mock",
            "inference_backend": selected_inference_backend,
        }

    @service.post("/v1/chat/completions")
    async def chat_completions(payload: ChatRequest, x_zro_nonce: Annotated[str, Header()]) -> JSONResponse:
        try:
            validate_nonce(x_zro_nonce)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        if payload.stream:
            raise HTTPException(status_code=400, detail="Streaming is not supported")
        prune()
        if len(attestations) >= capacity:
            raise HTTPException(status_code=503, detail="Attestation capacity exhausted")

        request_payload = payload.model_dump(exclude_unset=True)
        response_body: dict[str, Any] | None = None
        if selected_inference_backend == "sglang":
            client = sglang_client or httpx.AsyncClient()
            try:
                response_body = await sglang_complete(client, request_payload, base_url=sglang_url)
            except SGLangError as error:
                raise HTTPException(status_code=503, detail="SGLang inference unavailable") from error
            finally:
                if sglang_client is None:
                    await client.aclose()

        builder = build_sp1_exchange if proof_backend == "sp1" else build_mock_exchange
        try:
            headers, body, bundle = builder(
                "sha256:model",
                "sha256:runtime",
                request_payload,
                x_zro_nonce,
                response_body=response_body,
            )
        except ProofCliError as error:
            raise HTTPException(status_code=503, detail="SP1 proof generation unavailable") from error
        attestations[bundle["proof_id"]] = bundle
        return JSONResponse(content=body, headers=headers)

    @service.get("/zro/attestation/{proof_id}")
    async def get_attestation(proof_id: str) -> dict[str, Any]:
        prune()
        bundle = attestations.get(proof_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Attestation not found or expired")
        return bundle

    return service


app = create_app()
