from __future__ import annotations

import hashlib
from typing import Any, Mapping

from zro_attest.binding import POLICY_VERSION, PROOF_TTL_SECONDS, validate_nonce

STRING_FIELDS = ("session_id", "model_manifest_digest", "runtime_manifest_digest", "nonce", "request_commitment", "response_commitment", "coverage_commitment", "policy_version")
COUNTER_FIELDS = ("issued_at", "expires_at", "persistent_disk_writes", "network_egress_total", "network_egress_allowed", "network_egress_violations")
BOOLEAN_FIELDS = ("request_body_logged", "response_body_logged")
INPUT_FIELDS = STRING_FIELDS + COUNTER_FIELDS + BOOLEAN_FIELDS


def validate_digest(value: str) -> None:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise ValueError("Expected SHA-256 digest")
    validate_nonce(value[7:])


def digest_audit_input(value: Mapping[str, Any]) -> str:
    digest = hashlib.sha256(b"zro-audit-v5\0")
    for field in STRING_FIELDS:
        if type(value.get(field)) is not str:
            raise ValueError(f"Invalid audit field: {field}")
        encoded = value[field].encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    for field in COUNTER_FIELDS:
        counter = value.get(field)
        if type(counter) is not int or not 0 <= counter < 2**64:
            raise ValueError(f"Invalid audit counter: {field}")
        digest.update(counter.to_bytes(8, "big"))
    for field in BOOLEAN_FIELDS:
        if type(value.get(field)) is not bool:
            raise ValueError(f"Invalid audit flag: {field}")
        digest.update(bytes([value[field]]))
    return "sha256:" + digest.hexdigest()


def validate_audit_input(value: Mapping[str, Any]) -> None:
    computed = digest_audit_input(value)
    if computed != value.get("audit_digest"):
        raise ValueError("Audit input digest mismatch")
    for field in ("model_manifest_digest", "runtime_manifest_digest", "request_commitment", "response_commitment", "coverage_commitment"):
        validate_digest(value[field])
    validate_nonce(value["nonce"])
    if not value["session_id"] or len(value["session_id"].encode("utf-8")) > 128 or value["policy_version"] != POLICY_VERSION:
        raise ValueError("Unsupported audit identity or policy")
    if not value["issued_at"] < value["expires_at"] <= value["issued_at"] + PROOF_TTL_SECONDS:
        raise ValueError("Invalid audit validity window")
    if value["network_egress_total"] != value["network_egress_allowed"] + value["network_egress_violations"]:
        raise ValueError("Inconsistent network counters")
    if value["persistent_disk_writes"] or value["network_egress_violations"] or value["request_body_logged"] or value["response_body_logged"]:
        raise ValueError("Zero-retention policy violation")


def digest_coverage(value: Mapping[str, Any]) -> str:
    from zro_attest.canonical import response_commitment
    if not isinstance(value, dict):
        raise ValueError("Coverage envelope must be an object")
    return response_commitment({"domain": "zro-coverage-v1", "coverage": value})
