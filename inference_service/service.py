from __future__ import annotations
import uuid
from typing import Any
from zro_attest.protocol import create_audit_summary, digest_audit_summary

def build_mock_response(model_manifest_digest: str, runtime_manifest_digest: str) -> tuple[dict[str, str], dict[str, Any]]:
    session_id = str(uuid.uuid4())
    audit_summary = create_audit_summary(session_id, model_manifest_digest, runtime_manifest_digest)
    headers = {"X-Zro-Session-Id": session_id, "X-Zro-Model-Manifest-Digest": model_manifest_digest, "X-Zro-Runtime-Manifest-Digest": runtime_manifest_digest, "X-Zro-Audit-Digest": digest_audit_summary(audit_summary), "X-Zro-Proof-Id": f"proof-{session_id}", "X-Zro-Proof-Uri": f"/zro/attestation/proof-{session_id}", "X-Zro-Proof-System": "poc-mock", "X-Zro-Proof-Status": "ready"}
    body = {"id": session_id, "object": "chat.completion", "model": "zro-poc", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello from Zro PoC."}, "finish_reason": "stop"}]}
    return headers, body