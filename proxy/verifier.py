from __future__ import annotations

import time
from typing import Any, Mapping

from zro_attest.binding import POLICY_VERSION, PROOF_TTL_SECONDS, LEGACY_PROOF_TTL_SECONDS, RequestContext
from zro_attest.canonical import response_commitment
from zro_attest.protocol import digest_audit_summary
from zro_attest.proof_cli import ProofCliError, verify_sp1, verify_sp1_async


class VerificationError(ValueError):
    """Raised when evidence fails the requested verification policy."""


REQUIRED_HEADERS = ("X-Zro-Session-Id", "X-Zro-Model-Manifest-Digest", "X-Zro-Runtime-Manifest-Digest", "X-Zro-Audit-Digest", "X-Zro-Proof-Id", "X-Zro-Proof-Uri", "X-Zro-Proof-System", "X-Zro-Proof-Status", "X-Zro-Nonce", "X-Zro-Request-Commitment", "X-Zro-Policy-Version")


def _normalized(headers: Mapping[str, str]) -> dict[str, str]:
    return {name.lower(): value for name, value in headers.items()}


def verify_response_headers(headers: Mapping[str, str], trusted: Mapping[str, str]) -> None:
    normalized = _normalized(headers)
    for name in REQUIRED_HEADERS:
        if not normalized.get(name.lower()):
            raise VerificationError(f"Missing header: {name}")
    if normalized["x-zro-model-manifest-digest"] != trusted["model_manifest_digest"]:
        raise VerificationError("model_manifest_digest mismatch")
    if normalized["x-zro-runtime-manifest-digest"] != trusted["runtime_manifest_digest"]:
        raise VerificationError("runtime_manifest_digest mismatch")


def check_mock_exchange(headers: Mapping[str, str], bundle: Mapping[str, Any], trusted: Mapping[str, str], expected: RequestContext, *, now: int | None = None) -> None:
    """Check diagnostic consistency only; this never establishes proof validity."""
    verify_response_headers(headers, trusted)
    normalized = _normalized(headers)
    if normalized["x-zro-proof-status"] != "mock" or bundle.get("status") != "mock":
        raise VerificationError("Expected mock status; mock data is not a cryptographic proof")
    if bundle.get("bundle_version") != "0.3.0" or bundle.get("proof_system") != "poc-mock":
        raise VerificationError("Mock bundle metadata mismatch")
    if bundle.get("proof_id") != normalized["x-zro-proof-id"]:
        raise VerificationError("Proof ID mismatch")
    if normalized["x-zro-proof-uri"] != f"/zro/attestation/{bundle['proof_id']}":
        raise VerificationError("Proof URI mismatch")
    summary = bundle.get("audit_summary")
    if not isinstance(summary, dict):
        raise VerificationError("Missing audit summary")
    try:
        digest = digest_audit_summary(summary)
    except (TypeError, ValueError) as error:
        raise VerificationError("Invalid audit summary") from error
    if digest != bundle.get("audit_digest") or digest != normalized["x-zro-audit-digest"]:
        raise VerificationError("Audit summary content mismatch")
    expected_fields = {"session_id": normalized["x-zro-session-id"], "model_manifest_digest": trusted["model_manifest_digest"], "runtime_manifest_digest": trusted["runtime_manifest_digest"], "nonce": expected.nonce, "request_commitment": expected.commitment, "policy_version": expected.policy_version}
    for field, value in expected_fields.items():
        if summary.get(field) != value:
            raise VerificationError(f"Audit {field} mismatch")
    for field, value in (("nonce", expected.nonce), ("request_commitment", expected.commitment), ("policy_version", expected.policy_version)):
        if normalized["x-zro-" + field.replace("_", "-")] != value:
            raise VerificationError(f"Header {field} mismatch")
    issued_at, expires_at = summary.get("issued_at"), summary.get("expires_at")
    current_time = int(time.time()) if now is None else now
    if type(issued_at) is not int or type(expires_at) is not int or not issued_at <= current_time < expires_at or not 0 < expires_at - issued_at <= LEGACY_PROOF_TTL_SECONDS:
        raise VerificationError("Expired or invalid validity window")
    for field in ("persistent_disk_writes", "tmpfs_writes", "network_egress_total", "network_egress_allowed", "network_egress_violations"):
        if type(summary.get(field)) is not int or summary[field] < 0:
            raise VerificationError(f"Invalid audit counter: {field}")
    if summary["network_egress_total"] != summary["network_egress_allowed"] + summary["network_egress_violations"]:
        raise VerificationError("Inconsistent network counters")
    if summary["persistent_disk_writes"] != 0 or summary["network_egress_violations"] != 0:
        raise VerificationError("Zero-retention policy violation")
    if summary.get("request_body_logged") is not False or summary.get("response_body_logged") is not False:
        raise VerificationError("Sensitive body logging detected")
    if summary.get("status") != "success":
        raise VerificationError("Audit session did not succeed")
def check_sp1_binding(headers: Mapping[str, str], bundle: Mapping[str, Any], trusted: Mapping[str, str], expected: RequestContext, response_body: dict[str, Any], *, now: int | None = None) -> None:
    """Verify a real SP1 bundle and its HTTP/request bindings."""
    verify_response_headers(headers, trusted)
    normalized = _normalized(headers)
    if normalized["x-zro-proof-status"] != "ready" or bundle.get("proof_status") != "ready":
        raise VerificationError("SP1 proof is not ready")
    if bundle.get("bundle_version") != POLICY_VERSION or bundle.get("proof_system") != "sp1" or bundle.get("proof_system_version") != "6.8.1" or expected.policy_version != POLICY_VERSION:
        raise VerificationError("SP1 bundle metadata mismatch")
    if normalized["x-zro-proof-system"] != "sp1":
        raise VerificationError("Unexpected proof system")
    if normalized["x-zro-audit-digest"] != bundle.get("audit_digest"):
        raise VerificationError("Audit digest mismatch")
    if bundle.get("proof_id") != normalized["x-zro-proof-id"]:
        raise VerificationError("Proof ID mismatch")
    if bundle.get("proof_id") != "proof-" + str(bundle.get("session_id")):
        raise VerificationError("Proof ID session mismatch")
    if normalized["x-zro-proof-uri"] != f"/zro/attestation/{bundle['proof_id']}":
        raise VerificationError("Proof URI mismatch")
    expected_fields = {
        "session_id": normalized["x-zro-session-id"],
        "model_manifest_digest": trusted["model_manifest_digest"],
        "runtime_manifest_digest": trusted["runtime_manifest_digest"],
        "nonce": expected.nonce,
        "request_commitment": expected.commitment,
        "policy_version": expected.policy_version,
    }
    for field, value in expected_fields.items():
        if bundle.get(field) != value:
            raise VerificationError(f"SP1 bundle {field} mismatch")
    try:
        expected_response = response_commitment(response_body)
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        raise VerificationError("Invalid response encoding") from error
    if bundle.get("response_commitment") != expected_response or normalized.get("x-zro-response-commitment") != expected_response:
        raise VerificationError("Response commitment mismatch")
    for field, value in (("nonce", expected.nonce), ("request_commitment", expected.commitment), ("policy_version", expected.policy_version)):
        if normalized["x-zro-" + field.replace("_", "-")] != value:
            raise VerificationError(f"Header {field} mismatch")
    from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
    from audit_harness.rpc_provider import UnixCollectorProvider
    from zro_attest.audit_v5 import digest_audit_input, digest_coverage, validate_audit_input
    try:
        raw_coverage = bundle.get("coverage")
        if digest_coverage(raw_coverage) != bundle.get("coverage_commitment") or normalized.get("x-zro-coverage-commitment") != bundle.get("coverage_commitment"):
            raise ValueError("coverage commitment mismatch")
        coverage = CoverageEnvelope.from_dict(raw_coverage)
        observation = ObservedCompletion(response_body, expected.commitment, expected_response, "linux-request-v1", True, coverage.dropped_events, UnixCollectorProvider._counters(coverage), coverage)
        counters = observation.require_complete(expected.commitment, expected_collector_digest=trusted.get("collector_binary_digest"), expected_netlink_guard_digest=trusted.get("netlink_guard_object_digest"))
        audit_input = {field: bundle[field] for field in ("session_id", "model_manifest_digest", "runtime_manifest_digest", "nonce", "request_commitment", "response_commitment", "coverage_commitment", "policy_version", "issued_at", "expires_at")}
        audit_input.update(counters)
        audit_input["audit_digest"] = bundle["audit_digest"]
        validate_audit_input(audit_input)
    except (KeyError, TypeError, ValueError, ObservationError) as error:
        raise VerificationError("Invalid bound observation: " + str(error)) from error
    issued_at, expires_at = bundle.get("issued_at"), bundle.get("expires_at")
    current_time = int(time.time()) if now is None else now
    if type(issued_at) is not int or type(expires_at) is not int or not issued_at <= current_time < expires_at or not 0 < expires_at - issued_at <= PROOF_TTL_SECONDS:
        raise VerificationError("Expired or invalid validity window")
def check_sp1_exchange(headers: Mapping[str, str], bundle: Mapping[str, Any], trusted: Mapping[str, str], expected: RequestContext, *, response_body: dict[str, Any], now: int | None = None, verifier_command: list[str] | None = None) -> None:
    check_sp1_binding(headers, bundle, trusted, expected, response_body, now=now)
    try:
        verify_sp1(bundle, command=verifier_command)
    except ProofCliError as error:
        raise VerificationError("SP1 proof verification failed") from error
    check_sp1_binding(headers, bundle, trusted, expected, response_body, now=now)


async def check_sp1_exchange_async(headers: Mapping[str, str], bundle: Mapping[str, Any], trusted: Mapping[str, str], expected: RequestContext, *, response_body: dict[str, Any], verifier_command: list[str] | None = None) -> None:
    check_sp1_binding(headers, bundle, trusted, expected, response_body)
    try:
        await verify_sp1_async(bundle, command=verifier_command)
    except ProofCliError as error:
        if error.code != "INVALID_PROOF":
            raise
        raise VerificationError("SP1 proof verification failed") from error
    check_sp1_binding(headers, bundle, trusted, expected, response_body)
