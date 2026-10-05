from __future__ import annotations

import uuid
from typing import Any

from zro_attest.protocol import create_audit_summary, digest_audit_summary


def build_mock_exchange(model_manifest_digest: str, runtime_manifest_digest: str) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    session_id = str(uuid.uuid4())
    proof_id = f"proof-{session_id}"
    audit_summary = create_audit_summary(session_id, model_manifest_digest, runtime_manifest_digest)
    audit_digest = digest_audit_summary(audit_summary)
    attestation_bundle = {
        "bundle_version": "0.1.0",
        "proof_id": proof_id,
        "proof_system": "poc-mock",
        "proof_encoding": "json",
        "proof_valid": True,
        "audit_summary": audit_summary,
        "audit_digest": audit_digest,
    }
    headers = {
        "X-Zro-Session-Id": session_id,
        "X-Zro-Model-Manifest-Digest": model_manifest_digest,
        "X-Zro-Runtime-Manifest-Digest": runtime_manifest_digest,
        "X-Zro-Audit-Digest": audit_digest,
        "X-Zro-Proof-Id": proof_id,
        "X-Zro-Proof-Uri": f"/zro/attestation/{proof_id}",
        "X-Zro-Proof-System": "poc-mock",
        "X-Zro-Proof-Status": "ready",
    }
    body = {
        "id": session_id,
        "object": "chat.completion",
        "model": "zro-poc",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}],
    }
    return headers, body, attestation_bundle


def build_mock_response(model_manifest_digest: str, runtime_manifest_digest: str) -> tuple[dict[str, str], dict[str, Any]]:
    headers, body, _ = build_mock_exchange(model_manifest_digest, runtime_manifest_digest)
    return headers, body