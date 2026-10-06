from __future__ import annotations

import time
import uuid
from typing import Any

from zro_attest.binding import POLICY_VERSION, PROOF_TTL_SECONDS, request_commitment
from inference_service.audit import audit_overrides_from_env, create_session_audit
from zro_attest.protocol import digest_audit_summary
from zro_attest.proof_cli import prove_sp1


def build_mock_exchange(model_manifest_digest: str, runtime_manifest_digest: str, payload: dict[str, Any], nonce: str, *, now: int | None = None, audit_overrides: dict[str, Any] | None = None, response_body: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    issued_at = int(time.time()) if now is None else now
    session_id = str(uuid.uuid4())
    proof_id = f"proof-{session_id}"
    audit_summary = create_session_audit(session_id, model_manifest_digest, runtime_manifest_digest, audit_overrides if audit_overrides is not None else audit_overrides_from_env())
    audit_summary.update({"nonce": nonce, "request_commitment": request_commitment(payload, nonce), "policy_version": POLICY_VERSION, "issued_at": issued_at, "expires_at": issued_at + PROOF_TTL_SECONDS})
    audit_digest = digest_audit_summary(audit_summary)
    bundle = {"bundle_version": "0.3.0", "proof_id": proof_id, "proof_system": "poc-mock", "status": "mock", "audit_summary": audit_summary, "audit_digest": audit_digest}
    headers = {"X-Zro-Session-Id": session_id, "X-Zro-Model-Manifest-Digest": model_manifest_digest, "X-Zro-Runtime-Manifest-Digest": runtime_manifest_digest, "X-Zro-Audit-Digest": audit_digest, "X-Zro-Proof-Id": proof_id, "X-Zro-Proof-Uri": f"/zro/attestation/{proof_id}", "X-Zro-Proof-System": "poc-mock", "X-Zro-Proof-Status": "mock", "X-Zro-Nonce": nonce, "X-Zro-Request-Commitment": audit_summary["request_commitment"], "X-Zro-Policy-Version": POLICY_VERSION}
    body = response_body or {"id": session_id, "object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
    return headers, body, bundle
def build_sp1_exchange(model_manifest_digest: str, runtime_manifest_digest: str, payload: dict[str, Any], nonce: str, *, now: int | None = None, audit_overrides: dict[str, Any] | None = None, verifier_command: list[str] | None = None, response_body: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    issued_at = int(time.time()) if now is None else now
    session_id = str(uuid.uuid4())
    audit_summary = create_session_audit(session_id, model_manifest_digest, runtime_manifest_digest, audit_overrides if audit_overrides is not None else audit_overrides_from_env())
    audit_summary.update({"nonce": nonce, "request_commitment": request_commitment(payload, nonce), "policy_version": POLICY_VERSION, "issued_at": issued_at, "expires_at": issued_at + PROOF_TTL_SECONDS})
    audit_digest = digest_audit_summary(audit_summary)
    proof_input = {**audit_summary, "audit_digest": audit_digest}
    bundle = prove_sp1(proof_input, command=verifier_command)
    if bundle.get("session_id") != session_id:
        raise ValueError("SP1 bundle session binding mismatch")
    proof_id = bundle["proof_id"]
    headers = {
        "X-Zro-Session-Id": session_id,
        "X-Zro-Model-Manifest-Digest": model_manifest_digest,
        "X-Zro-Runtime-Manifest-Digest": runtime_manifest_digest,
        "X-Zro-Audit-Digest": audit_digest,
        "X-Zro-Proof-Id": proof_id,
        "X-Zro-Proof-Uri": f"/zro/attestation/{proof_id}",
        "X-Zro-Proof-System": "sp1",
        "X-Zro-Proof-Status": "ready",
        "X-Zro-Nonce": nonce,
        "X-Zro-Request-Commitment": proof_input["request_commitment"],
        "X-Zro-Policy-Version": POLICY_VERSION,
    }
    body = response_body or {"id": session_id, "object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
    return headers, body, bundle
