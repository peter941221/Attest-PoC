from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from zro_attest.protocol import digest_audit_summary


class VerificationError(ValueError):
    """Raised when a response cannot be trusted by the PoC policy."""


REQUIRED_HEADERS = ("X-Zro-Session-Id", "X-Zro-Model-Manifest-Digest", "X-Zro-Runtime-Manifest-Digest", "X-Zro-Audit-Digest", "X-Zro-Proof-Id", "X-Zro-Proof-Uri", "X-Zro-Proof-System", "X-Zro-Proof-Status")


def verify_response_headers(headers: Mapping[str, str], trusted: Mapping[str, str]) -> None:
    for name in REQUIRED_HEADERS:
        if not headers.get(name):
            raise VerificationError(f"Missing header: {name}")
    if headers["X-Zro-Model-Manifest-Digest"] != trusted["model_manifest_digest"]:
        raise VerificationError("Model manifest digest mismatch")
    if headers["X-Zro-Runtime-Manifest-Digest"] != trusted["runtime_manifest_digest"]:
        raise VerificationError("Runtime manifest digest mismatch")
    proof_status = headers["X-Zro-Proof-Status"]
    if proof_status == "pending":
        raise VerificationError("Proof pending: fail closed before releasing sensitive output")
    if proof_status != "ready":
        raise VerificationError("Invalid proof status")


def verify_attestation_bundle(headers: Mapping[str, str], bundle: Mapping[str, Any], trusted: Mapping[str, str]) -> None:
    verify_response_headers(headers, trusted)
    if bundle.get("proof_id") != headers["X-Zro-Proof-Id"]:
        raise VerificationError("Proof ID mismatch")
    if bundle.get("proof_system") != headers["X-Zro-Proof-System"]:
        raise VerificationError("Proof system mismatch")
    if bundle.get("proof_valid") is not True:
        raise VerificationError("Mock proof is not valid")
    audit_summary = bundle.get("audit_summary")
    if not isinstance(audit_summary, dict):
        raise VerificationError("Missing audit summary")
    if bundle.get("audit_digest") != headers["X-Zro-Audit-Digest"]:
        raise VerificationError("Audit digest mismatch")
    if digest_audit_summary(audit_summary) != headers["X-Zro-Audit-Digest"]:
        raise VerificationError("Audit summary content mismatch")
    if audit_summary.get("session_id") != headers["X-Zro-Session-Id"]:
        raise VerificationError("Session ID mismatch")
    if audit_summary.get("model_manifest_digest") != trusted["model_manifest_digest"]:
        raise VerificationError("Audit model digest mismatch")
    if audit_summary.get("runtime_manifest_digest") != trusted["runtime_manifest_digest"]:
        raise VerificationError("Audit runtime digest mismatch")
    if audit_summary.get("persistent_disk_writes") != 0:
        raise VerificationError("Persistent disk write detected")
    if audit_summary.get("network_egress_violations") != 0:
        raise VerificationError("Network egress violation detected")
    if audit_summary.get("request_body_logged") is not False or audit_summary.get("response_body_logged") is not False:
        raise VerificationError("Sensitive body logging detected")