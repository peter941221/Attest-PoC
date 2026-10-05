from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from inference_service.service import build_mock_exchange

app = FastAPI(title="Zro Attest Mock Inference Service", version="0.1.0")
MODEL_MANIFEST_DIGEST = "sha256:model"
RUNTIME_MANIFEST_DIGEST = "sha256:runtime"
ATTESTATIONS: dict[str, dict[str, Any]] = {}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> JSONResponse:
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    headers, body, attestation_bundle = build_mock_exchange(MODEL_MANIFEST_DIGEST, RUNTIME_MANIFEST_DIGEST)
    ATTESTATIONS[attestation_bundle["proof_id"]] = attestation_bundle
    return JSONResponse(content=body, headers=headers)


@app.get("/zro/attestation/{proof_id}")
async def get_attestation(proof_id: str) -> dict[str, Any]:
    bundle = ATTESTATIONS.get(proof_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Attestation not found")
    return bundle