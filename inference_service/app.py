from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from audit_harness.provider import AuditProvider, ObservationError
from audit_harness.rpc_provider import UnixCollectorProvider
from inference_service.service import build_mock_exchange, finish_sp1_exchange, prepare_sp1_input
from inference_service.sglang_client import SGLangError, complete as sglang_complete
from zro_attest.audit_v5 import validate_audit_input, validate_digest
from zro_attest.binding import request_commitment, validate_nonce
from zro_attest.config import load_manifest, select_mode
from zro_attest.http import read_request, run_until_disconnect
from zro_attest.proof_cli import ProofCliError, prove_sp1_async, resolve_proof_command
from zro_attest.runtime import AttestationStore, CapacityError, SerialGate

logger = logging.getLogger(__name__)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(pattern=r"^(system|user|assistant)$")
    content: str = Field(min_length=1, max_length=16384)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(pattern=r"^zro-poc$")
    messages: list[Message] = Field(min_length=1, max_length=64)
    stream: bool = False


def create_app(*, capacity: int = 128, inference_backend: str | None = None, sglang_client: httpx.AsyncClient | None = None, sglang_url: str | None = None, mode: str | None = None, audit_provider: AuditProvider | None = None, model_manifest: str | None = None, runtime_manifest: str | None = None, proof_command: list[str] | None = None, trusted_collector_digest: str | None = None, waiting_capacity: int = 4) -> FastAPI:
    selected_mode = select_mode(mode)
    selected_backend = inference_backend or os.environ.get("ZRO_INFERENCE_BACKEND", "mock")
    proof_backend = os.environ.get("ZRO_PROOF_BACKEND", "sp1" if selected_mode == "strict" else "mock")
    if selected_backend not in {"mock", "sglang"} or proof_backend not in {"mock", "sp1"}:
        raise ValueError("Unsupported backend")
    if selected_mode == "diagnostic" and proof_backend != "mock":
        raise ValueError("Diagnostic mode requires the mock proof backend")
    collector_socket = os.environ.get("ZRO_COLLECTOR_SOCKET", "")
    selected_audit_provider = audit_provider
    if selected_audit_provider is None and collector_socket:
        timeout = float(os.environ.get("ZRO_COLLECTOR_TIMEOUT_SECONDS", "5"))
        selected_audit_provider = UnixCollectorProvider(collector_socket, timeout_seconds=timeout, worker_socket=os.environ.get("ZRO_WORKER_SOCKET") or None)
    expected_collector_digest = trusted_collector_digest or os.environ.get("ZRO_TRUSTED_COLLECTOR_DIGEST", "")
    expected_netlink_guard_digest = os.environ.get("ZRO_TRUSTED_NETLINK_GUARD_DIGEST")
    store = AttestationStore(capacity)
    gate = SerialGate(waiting_capacity=waiting_capacity)
    digests = {}

    async def configure() -> None:
        if selected_mode in {"diagnostic", "post-audit"}:
            return
        if proof_backend != "sp1" or selected_backend != "sglang" or selected_audit_provider is None:
            raise ObservationError("Strict mode requires SP1, SGLang, and an independent audit provider")
        if isinstance(selected_audit_provider, UnixCollectorProvider):
            if not selected_audit_provider.worker_socket or sglang_client is not None or sglang_url not in (None, "http://localhost"):
                raise ObservationError("Strict RPC observation requires the collector-owned worker Unix socket, not an external SGLang endpoint")
        try:
            validate_digest(expected_collector_digest)
        except ValueError as error:
            raise ObservationError("Strict mode requires a trusted collector binary digest") from error
        resolve_proof_command(proof_command)
        if not digests:
            model_path = model_manifest or os.environ.get("ZRO_MODEL_MANIFEST_PATH")
            runtime_path = runtime_manifest or os.environ.get("ZRO_RUNTIME_MANIFEST_PATH")
            if not model_path or not runtime_path:
                raise ValueError("Strict mode requires real manifests")
            model_digest, _ = await asyncio.to_thread(load_manifest, model_path, model=True)
            runtime_digest, _ = await asyncio.to_thread(load_manifest, runtime_path, model=False)
            digests.update(model_manifest_digest=model_digest, runtime_manifest_digest=runtime_digest)

    @asynccontextmanager
    async def lifespan(service: FastAPI):
        try:
            await configure()
            yield
        finally:
            store.close()

    service = FastAPI(title="Zro Attest Inference Service", version="0.5.0", lifespan=lifespan)
    service.state.attestations = store
    service.state.admission = gate
    service.state.post_audit_tasks = set()

    def schedule_post_audit(body: dict[str, Any], request_digest: str) -> None:
        observe_completed = getattr(selected_audit_provider, "observe_completed", None) if selected_audit_provider is not None else None
        if observe_completed is None:
            logger.warning("post_audit_unavailable reason=provider_has_no_completed_observer")
            return
        task = asyncio.create_task(observe_completed(body, request_digest))
        service.state.post_audit_tasks.add(task)
        task.add_done_callback(service.state.post_audit_tasks.discard)

        def report_done(completed: asyncio.Task[Any]) -> None:
            if completed.cancelled():
                logger.warning("post_audit_cancelled")
                return
            error = completed.exception()
            if error is not None:
                logger.warning("post_audit_failed category=%s", type(error).__name__)
            else:
                logger.info("post_audit_completed")

        task.add_done_callback(report_done)

    @service.get("/health")
    async def health() -> JSONResponse:
        ready = selected_mode in {"diagnostic", "post-audit"} or bool(digests)
        return JSONResponse({"status": "ok" if ready else "not-ready", "mode": selected_mode, "proof_system": proof_backend, "inference_backend": selected_backend, "observation": "configured" if selected_audit_provider is not None else "unavailable"}, status_code=200 if ready else 503)

    @service.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        nonce = request.headers.get("x-zro-nonce")
        if nonce is None:
            raise HTTPException(status_code=422, detail="Nonce required")
        try:
            validate_nonce(nonce)
            raw_payload = await read_request(request)
            payload = ChatRequest.model_validate(raw_payload)
        except ValidationError as error:
            raise HTTPException(status_code=422, detail="Invalid chat request") from error
        except TimeoutError as error:
            raise HTTPException(status_code=408, detail="REQUEST_BODY_TIMEOUT") from error
        except (ValueError, TypeError, UnicodeError, RecursionError) as error:
            raise HTTPException(status_code=400, detail="Invalid request encoding or nonce") from error
        if payload.stream:
            raise HTTPException(status_code=400, detail="Streaming is not supported")

        async def exchange() -> JSONResponse:
            async with gate.slot():
                await configure()
                store.prune()
                if len(store.bundles) >= store.capacity:
                    raise CapacityError("Attestation capacity exhausted")
                request_payload = raw_payload

                async def completion() -> dict[str, Any]:
                    if selected_backend == "mock":
                        return {"object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
                    base_url = sglang_url
                    if selected_mode == "strict" and isinstance(selected_audit_provider, UnixCollectorProvider):
                        client = httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=selected_audit_provider.worker_socket, trust_env=False), trust_env=False)
                        base_url = "http://localhost"
                    else:
                        client = sglang_client or httpx.AsyncClient(trust_env=False)
                    try:
                        return await sglang_complete(client, request_payload, base_url=base_url)
                    finally:
                        if sglang_client is None:
                            await client.aclose()

                if selected_mode == "diagnostic":
                    body = await completion()
                    headers, body, bundle = build_mock_exchange("sha256:model", "sha256:runtime", request_payload, nonce, response_body=body)
                elif selected_mode == "post-audit":
                    body = await completion()
                    schedule_post_audit(body, request_commitment(request_payload, nonce))
                    headers, body, bundle = build_mock_exchange("sha256:model", "sha256:runtime", request_payload, nonce, response_body=body)
                else:
                    observation = await selected_audit_provider.observe(completion, request_commitment(request_payload, nonce))
                    counters = observation.require_complete(request_commitment(request_payload, nonce), expected_collector_digest=expected_collector_digest, expected_netlink_guard_digest=expected_netlink_guard_digest)
                    proof_input, body = prepare_sp1_input(digests["model_manifest_digest"], digests["runtime_manifest_digest"], request_payload, nonce, audit_overrides=counters, response_body=observation.body, coverage=observation.coverage.as_dict())
                    try:
                        validate_audit_input(proof_input)
                    except ValueError as error:
                        raise ProofCliError("Observed policy rejected", code="POLICY_REJECTED") from error
                    bundle = await prove_sp1_async(proof_input, command=proof_command)
                    headers, body, bundle = finish_sp1_exchange(proof_input, body, bundle, coverage=observation.coverage.as_dict())
                store.put(bundle)
                logger.info("attestation_published mode=%s proof_system=%s", selected_mode, proof_backend)
                return JSONResponse(content=body, headers=headers)

        try:
            return await run_until_disconnect(request, exchange())
        except ObservationError as error:
            logger.warning("attestation_rejected category=OBSERVATION_UNKNOWN")
            raise HTTPException(status_code=503, detail="OBSERVATION_UNKNOWN") from error
        except ProofCliError as error:
            logger.warning("attestation_rejected category=%s", error.code)
            raise HTTPException(status_code=503, detail=error.code) from error
        except (TimeoutError, CapacityError) as error:
            raise HTTPException(status_code=503, detail="TIMEOUT" if isinstance(error, TimeoutError) else "CAPACITY_EXHAUSTED") from error
        except SGLangError as error:
            raise HTTPException(status_code=503, detail="INFERENCE_UNAVAILABLE") from error
        except (ValueError, OSError, TypeError, KeyError) as error:
            raise HTTPException(status_code=503, detail="INVALID_CONFIGURATION_OR_BUNDLE") from error

    @service.get("/zro/attestation/{proof_id}")
    async def get_attestation(proof_id: str) -> dict[str, Any]:
        bundle = store.get(proof_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Attestation not found or expired")
        return bundle

    return service


app = create_app()
