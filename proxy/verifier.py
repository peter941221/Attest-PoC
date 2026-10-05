from __future__ import annotations
from typing import Mapping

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