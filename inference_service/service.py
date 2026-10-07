from __future__ import annotations

import time
import uuid
from typing import Any

from zro_attest.binding import POLICY_VERSION, PROOF_TTL_SECONDS, LEGACY_POLICY_VERSION, LEGACY_PROOF_TTL_SECONDS, request_commitment
from zro_attest.audit_v5 import digest_coverage, digest_audit_input
from zro_attest.canonical import response_commitment
from inference_service.audit import audit_overrides_from_env, create_session_audit
from zro_attest.protocol import digest_audit_summary
from zro_attest.proof_cli import prove_sp1


def build_mock_exchange(model_manifest_digest: str, runtime_manifest_digest: str, payload: dict[str, Any], nonce: str, *, now: int | None = None, audit_overrides: dict[str, Any] | None = None, response_body: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    issued_at = int(time.time()) if now is None else now
    session_id = str(uuid.uuid4())
    proof_id = f"proof-{session_id}"
    audit_summary = create_session_audit(session_id, model_manifest_digest, runtime_manifest_digest, audit_overrides if audit_overrides is not None else audit_overrides_from_env())
    audit_summary.update({"nonce": nonce, "request_commitment": request_commitment(payload, nonce), "policy_version": LEGACY_POLICY_VERSION, "issued_at": issued_at, "expires_at": issued_at + LEGACY_PROOF_TTL_SECONDS})
    audit_digest = digest_audit_summary(audit_summary)
    bundle = {"bundle_version": "0.3.0", "proof_id": proof_id, "proof_system": "poc-mock", "status": "mock", "audit_summary": audit_summary, "audit_digest": audit_digest}
    headers = {"X-Zro-Session-Id": session_id, "X-Zro-Model-Manifest-Digest": model_manifest_digest, "X-Zro-Runtime-Manifest-Digest": runtime_manifest_digest, "X-Zro-Audit-Digest": audit_digest, "X-Zro-Proof-Id": proof_id, "X-Zro-Proof-Uri": f"/zro/attestation/{proof_id}", "X-Zro-Proof-System": "poc-mock", "X-Zro-Proof-Status": "mock", "X-Zro-Nonce": nonce, "X-Zro-Request-Commitment": audit_summary["request_commitment"], "X-Zro-Policy-Version": LEGACY_POLICY_VERSION}
    body = response_body or {"id": session_id, "object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
    return headers, body, bundle
def build_sp1_exchange(model_manifest_digest: str, runtime_manifest_digest: str, payload: dict[str, Any], nonce: str, *, now: int | None = None, audit_overrides: dict[str, Any] | None = None, verifier_command: list[str] | None = None, response_body: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    proof_input, body = prepare_sp1_input(model_manifest_digest, runtime_manifest_digest, payload, nonce, now=now, audit_overrides=audit_overrides, response_body=response_body)
    bundle = prove_sp1(proof_input, command=verifier_command)
    return finish_sp1_exchange(proof_input, body, bundle)


def prepare_sp1_input(model_manifest_digest: str, runtime_manifest_digest: str, payload: dict[str, Any], nonce: str, *, now: int | None = None, audit_overrides: dict[str, Any] | None = None, response_body: dict[str, Any] | None = None, coverage: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    issued_at = int(time.time()) if now is None else now
    session_id = str(uuid.uuid4())
    overrides = audit_overrides if audit_overrides is not None else audit_overrides_from_env()
    body = response_body if response_body is not None else {"id": session_id, "object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
    proof_input = {"session_id": session_id, "model_manifest_digest": model_manifest_digest, "runtime_manifest_digest": runtime_manifest_digest,
        "persistent_disk_writes": overrides.get("persistent_disk_writes", 0),
        "network_egress_total": overrides.get("network_egress_total", overrides.get("network_egress_violations", 0)),
        "network_egress_allowed": overrides.get("network_egress_allowed", 0),
        "network_egress_violations": overrides.get("network_egress_violations", 0),
        "request_body_logged": overrides.get("request_body_logged", False), "response_body_logged": overrides.get("response_body_logged", False)}
    proof_input.update({"nonce": nonce, "request_commitment": request_commitment(payload, nonce), "response_commitment": response_commitment(body), "policy_version": POLICY_VERSION, "issued_at": issued_at, "expires_at": issued_at + PROOF_TTL_SECONDS})
    proof_input["coverage_commitment"] = digest_coverage(coverage) if coverage is not None else response_commitment({"domain": "unbound-diagnostic-observation-v1"})
    proof_input["audit_digest"] = digest_audit_input(proof_input)
    return proof_input, body


def finish_sp1_exchange(proof_input: dict[str, Any], body: dict[str, Any], bundle: dict[str, Any], *, coverage: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    if response_commitment(body) != proof_input["response_commitment"]:
        raise ValueError("Response changed during proving")
    if bundle.get("session_id") != proof_input["session_id"]:
        raise ValueError("SP1 bundle session binding mismatch")
    for field in ("model_manifest_digest", "runtime_manifest_digest", "nonce", "request_commitment", "response_commitment", "coverage_commitment", "policy_version", "issued_at", "expires_at", "audit_digest"):
        if bundle.get(field) != proof_input[field]:
            raise ValueError(f"SP1 bundle {field} binding mismatch")
    if bundle.get("bundle_version") != POLICY_VERSION or bundle.get("proof_system") != "sp1" or bundle.get("proof_system_version") != "6.8.1" or bundle.get("proof_status") != "ready" or bundle.get("proof_id") != "proof-" + proof_input["session_id"]:
        raise ValueError("SP1 bundle metadata mismatch")
    if coverage is not None:
        if digest_coverage(coverage) != proof_input["coverage_commitment"]:
            raise ValueError("Coverage changed during proving")
        bundle = {**bundle, "coverage": coverage}
    proof_id = bundle["proof_id"]
    headers = {
        "X-Zro-Session-Id": proof_input["session_id"],
        "X-Zro-Model-Manifest-Digest": proof_input["model_manifest_digest"],
        "X-Zro-Runtime-Manifest-Digest": proof_input["runtime_manifest_digest"],
        "X-Zro-Audit-Digest": proof_input["audit_digest"],
        "X-Zro-Proof-Id": proof_id,
        "X-Zro-Proof-Uri": f"/zro/attestation/{proof_id}",
        "X-Zro-Proof-System": "sp1",
        "X-Zro-Coverage-Commitment": proof_input["coverage_commitment"],
        "X-Zro-Proof-Status": "ready",
        "X-Zro-Nonce": proof_input["nonce"],
        "X-Zro-Request-Commitment": proof_input["request_commitment"],
        "X-Zro-Policy-Version": POLICY_VERSION,
        "X-Zro-Response-Commitment": proof_input["response_commitment"],
    }
    return headers, body, bundle
