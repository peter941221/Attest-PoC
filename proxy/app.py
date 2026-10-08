from __future__ import annotations

import math
import logging
import os
from contextlib import asynccontextmanager
from typing import Mapping

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from proxy.verifier import VerificationError, check_mock_exchange, check_sp1_exchange_async
from zro_attest.binding import LEGACY_POLICY_VERSION, POLICY_VERSION, RequestContext, request_commitment, validate_nonce
from zro_attest.config import select_mode, trusted_digests
from zro_attest.http import fetch_json, read_request, run_until_disconnect
from zro_attest.runtime import CapacityError, ReplayError, ReplayGuard, SerialGate
from zro_attest.proof_cli import ProofCliError, resolve_proof_command

logger = logging.getLogger(__name__)


def create_proxy_app(*, upstream_client: httpx.AsyncClient | None = None, upstream_url: str | None = None, trusted: Mapping[str, str] | None = None, verifier_command: list[str] | None = None, mode: str | None = None, waiting_capacity: int = 4) -> FastAPI:
    selected_mode = select_mode(mode)
    base_url = upstream_url or os.environ.get("ZRO_UPSTREAM_URL", "http://127.0.0.1:8000")
    upstream_timeout = float(os.environ.get("ZRO_UPSTREAM_TIMEOUT_SECONDS", "300"))
    if not math.isfinite(upstream_timeout) or not 0 < upstream_timeout <= 300:
        raise ValueError("Upstream timeout must be finite and at most 300 seconds")
    configured = dict(trusted) if trusted is not None else {
        "model_manifest_digest": os.environ.get("ZRO_TRUSTED_MODEL_DIGEST", "sha256:model" if selected_mode == "diagnostic" else ""),
        "runtime_manifest_digest": os.environ.get("ZRO_TRUSTED_RUNTIME_DIGEST", "sha256:runtime" if selected_mode == "diagnostic" else ""),
        "collector_binary_digest": os.environ.get("ZRO_TRUSTED_COLLECTOR_DIGEST", ""),
        **({"netlink_guard_object_digest": os.environ["ZRO_TRUSTED_NETLINK_GUARD_DIGEST"]} if "ZRO_TRUSTED_NETLINK_GUARD_DIGEST" in os.environ else {}),
    }
    gate = SerialGate(waiting_capacity=waiting_capacity)
    replay_guard = ReplayGuard()

    def configure() -> None:
        if selected_mode == "strict":
            trusted_digests(configured)
            from zro_attest.audit_v5 import validate_digest
            validate_digest(configured.get("collector_binary_digest"))
            resolve_proof_command(verifier_command)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure()
        try:
            yield
        finally:
            replay_guard.close()

    app = FastAPI(title="Zro Attest Proxy", version="0.5.0", lifespan=lifespan)
    app.state.admission = gate
    app.state.replay_guard = replay_guard

    @app.get("/health")
    async def health() -> JSONResponse:
        try:
            configure()
        except (ValueError, ProofCliError):
            return JSONResponse({"status": "not-ready", "mode": selected_mode}, status_code=503)
        return JSONResponse({"status": "ok", "mode": selected_mode, "verification": "strict" if selected_mode == "strict" else "diagnostic-only"})

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        nonce = request.headers.get("x-zro-nonce")
        try:
            validate_nonce(nonce)
            payload = await read_request(request)
            if payload.get("stream") not in (None, False):
                raise ValueError("Streaming is unsupported")
            expected = RequestContext(nonce, request_commitment(payload, nonce), POLICY_VERSION if selected_mode == "strict" else LEGACY_POLICY_VERSION)
        except TimeoutError as error:
            raise HTTPException(status_code=408, detail="REQUEST_BODY_TIMEOUT") from error
        except (TypeError, ValueError, UnicodeError, RecursionError) as error:
            raise HTTPException(status_code=400, detail="Invalid request") from error

        async def exchange() -> JSONResponse:
            async with gate.slot():
                configure()
                if selected_mode == "strict":
                    replay_guard.claim(nonce)
                client = upstream_client or httpx.AsyncClient(base_url=base_url, timeout=upstream_timeout, trust_env=False)
                try:
                    status, headers, body = await fetch_json(client, "POST", "/v1/chat/completions", json=payload, headers={"X-Zro-Nonce": nonce})
                    if status != 200:
                        raise HTTPException(status_code=503, detail="UPSTREAM_UNAVAILABLE")
                    proof_system = headers.get("x-zro-proof-system")
                    if selected_mode == "strict" and proof_system != "sp1":
                        raise VerificationError("Strict mode requires SP1")
                    if selected_mode in {"diagnostic", "post-audit"} and proof_system != "poc-mock":
                        raise VerificationError("Diagnostic mode requires mock evidence")
                    proof_id = headers.get("x-zro-proof-id", "")
                    if not proof_id or len(proof_id) > 134 or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for character in proof_id) or headers.get("x-zro-proof-uri") != "/zro/attestation/" + proof_id:
                        raise VerificationError("Unsafe proof reference")
                    status, _, bundle = await fetch_json(client, "GET", "/zro/attestation/" + proof_id, limit=32 * 1024 * 1024)
                    if status != 200:
                        raise VerificationError("Attestation unavailable")
                    if selected_mode == "strict":
                        await check_sp1_exchange_async(headers, bundle, configured, expected, response_body=body, verifier_command=verifier_command)
                    else:
                        check_mock_exchange(headers, bundle, configured, expected)
                    logger.info("response_released mode=%s", selected_mode)
                    return JSONResponse(content=body, headers={"X-Zro-Verification": "verified" if selected_mode == "strict" else "diagnostic", "X-Zro-Proof-Id": proof_id, "X-Zro-Proof-System": proof_system})
                finally:
                    if upstream_client is None:
                        await client.aclose()

        try:
            return await run_until_disconnect(request, exchange())
        except (VerificationError, ValueError, TypeError, KeyError, RecursionError) as error:
            logger.warning("response_blocked category=INVALID_PROOF_OR_CONFIGURATION")
            raise HTTPException(status_code=502, detail="INVALID_PROOF_OR_CONFIGURATION") from error
        except httpx.HTTPError as error:
            raise HTTPException(status_code=503, detail="UPSTREAM_UNAVAILABLE") from error
        except ProofCliError as error:
            logger.warning("response_blocked category=%s", error.code)
            raise HTTPException(status_code=503, detail=error.code) from error
        except ReplayError as error:
            raise HTTPException(status_code=409, detail="NONCE_ALREADY_USED") from error
        except (TimeoutError, CapacityError) as error:
            raise HTTPException(status_code=503, detail="TIMEOUT" if isinstance(error, TimeoutError) else "CAPACITY_EXHAUSTED") from error

    return app


app = create_proxy_app()
