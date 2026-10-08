from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping
from dataclasses import fields

from proxy.verifier import check_sp1_exchange
from zro_attest.binding import POLICY_VERSION, RequestContext, request_commitment, validate_nonce
from zro_attest.release_manifest import file_digest, public_key_fingerprint, validate_production_manifest, verify_manifest
from audit_harness.provider import CoverageEnvelope
from zro_attest.audit_v5 import digest_coverage


BUNDLE_FIELDS = frozenset({
    "bundle_version", "proof_id", "proof_system", "proof_system_version", "proof_status",
    "proof_encoding", "proof_bytes", "public_values", "guest_program_id", "audit_digest",
    "session_id", "nonce", "request_commitment", "response_commitment", "coverage_commitment",
    "policy_version", "model_manifest_digest", "runtime_manifest_digest", "issued_at", "expires_at",
    "persistent_disk_writes", "network_egress_total", "network_egress_allowed",
    "network_egress_violations", "request_body_logged", "response_body_logged", "coverage",
})


def validate_evidence_schema(pack: dict[str, Any]) -> None:
    validate_metadata_only(pack)
    if set(pack) != {"evidence_version", "release_id", "mode", "proof_bundle"}:
        raise ValueError("unexpected evidence fields")
    bundle = pack.get("proof_bundle")
    if not isinstance(bundle, dict) or set(bundle) - BUNDLE_FIELDS:
        raise ValueError("unexpected proof bundle fields")
    coverage = bundle.get("coverage")
    allowed = {field.name for field in fields(CoverageEnvelope)}
    if not isinstance(coverage, dict) or set(coverage) - allowed:
        raise ValueError("unexpected coverage fields")


def verify_release_files(manifest: dict[str, Any], signature: str, public_key: bytes, pinned_fingerprint: str, artifacts: Mapping[str, Path]) -> dict[str, Path]:
    validate_production_manifest(manifest)
    actual_key = public_key_fingerprint(public_key)
    if not pinned_fingerprint or actual_key != pinned_fingerprint or manifest["public_key_fingerprint"] != pinned_fingerprint:
        raise ValueError("release public key is not customer-pinned")
    verify_manifest(manifest, signature, public_key)
    expected_files = manifest["files"]
    if set(artifacts) != set(expected_files):
        raise ValueError("every release artifact must be supplied exactly once")
    roles = {}
    for name, path in artifacts.items():
        if file_digest(path) != expected_files[name]:
            raise ValueError("release artifact digest mismatch: " + name)
        role = manifest["artifact_roles"][name]
        if role in roles:
            raise ValueError("ambiguous release artifact role: " + role)
        roles[role] = Path(path)
    return roles


def evidence_headers(bundle: Mapping[str, Any]) -> dict[str, str]:
    fields = {
        "Session-Id": "session_id", "Model-Manifest-Digest": "model_manifest_digest",
        "Runtime-Manifest-Digest": "runtime_manifest_digest", "Audit-Digest": "audit_digest",
        "Proof-Id": "proof_id", "Proof-System": "proof_system", "Proof-Status": "proof_status",
        "Nonce": "nonce", "Request-Commitment": "request_commitment", "Response-Commitment": "response_commitment",
        "Coverage-Commitment": "coverage_commitment", "Policy-Version": "policy_version",
    }
    headers = {"X-Zro-" + name: bundle[field] for name, field in fields.items()}
    headers["X-Zro-Proof-Uri"] = "/zro/attestation/" + bundle["proof_id"]
    return headers


def validate_metadata_only(value: Any) -> None:
    if isinstance(value, dict):
        if set(value) & {"body", "request_body", "response_body", "prompt", "messages", "choices"}:
            raise ValueError("evidence pack must not contain request/response bodies")
        for nested in value.values():
            validate_metadata_only(nested)
    elif isinstance(value, list):
        for nested in value:
            validate_metadata_only(nested)


def build_evidence_pack(bundle: dict[str, Any], release_id: str) -> dict[str, Any]:
    pack = {"evidence_version": "zro-evidence-v1", "release_id": release_id, "mode": "strict", "proof_bundle": bundle}
    validate_evidence_schema(pack)
    if not release_id or bundle.get("bundle_version") != POLICY_VERSION or bundle.get("proof_status") != "ready" or bundle.get("proof_system") != "sp1" or not isinstance(bundle.get("coverage"), dict):
        raise ValueError("strict evidence requires a bound v0.5 proof and coverage envelope")
    if digest_coverage(bundle["coverage"]) != bundle.get("coverage_commitment"):
        raise ValueError("evidence coverage is not bound to its proof bundle")
    return pack


def verify_evidence_pack(pack: dict[str, Any], manifest: dict[str, Any], signature: str, public_key: bytes, pinned_fingerprint: str, artifacts: Mapping[str, Path], request: dict[str, Any], response: dict[str, Any], trusted: Mapping[str, str], *, expected_nonce: str, now: int | None = None) -> dict[str, Any]:
    roles = verify_release_files(manifest, signature, public_key, pinned_fingerprint, artifacts)
    validate_evidence_schema(pack)
    if pack.get("evidence_version") != "zro-evidence-v1" or pack.get("mode") != "strict" or pack.get("release_id") != manifest["release_id"]:
        raise ValueError("evidence release or strict mode mismatch")
    bundle = pack["proof_bundle"]
    if bundle.get("guest_program_id") != file_digest(roles["sp1-guest"]):
        raise ValueError("proof guest identity does not match signed release")
    pinned = dict(trusted)
    pinned["collector_binary_digest"] = file_digest(roles["collector"])
    if bundle.get("coverage", {}).get("syscall_abi_version") == "linux-syscall-v4":
        if "netlink-guard-object" not in roles:
            raise ValueError("signed release is missing the netlink guard object")
        pinned["netlink_guard_object_digest"] = file_digest(roles["netlink-guard-object"])
    validate_nonce(expected_nonce)
    if bundle.get("nonce") != expected_nonce:
        raise ValueError("evidence nonce does not match the customer request challenge")
    expected = RequestContext(expected_nonce, request_commitment(request, expected_nonce), POLICY_VERSION)
    check_sp1_exchange(evidence_headers(bundle), bundle, pinned, expected, response_body=response, now=now, verifier_command=[str(roles["sp1-host"])])
    return {"status": "PASS", "verification": "offline-evidence", "manifest_version": manifest["manifest_version"], "release_id": manifest["release_id"], "signature_verified": True, "pinned_public_key_verified": True, "all_artifact_digests_verified": True, "sp1_verified": True, "normal_bundle_verified": True, "request_digest": expected.commitment, "response_digest": bundle["response_commitment"], "coverage_commitment": bundle["coverage_commitment"]}
