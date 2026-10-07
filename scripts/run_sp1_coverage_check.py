from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from inference_service.service import finish_sp1_exchange, prepare_sp1_input
from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc_provider import UnixCollectorProvider
from proxy.verifier import VerificationError, check_sp1_exchange
from zro_attest.audit_v5 import digest_audit_input, digest_coverage, validate_digest
from zro_attest.binding import RequestContext, request_commitment
from zro_attest.canonical import decode_json_object, response_commitment
from zro_attest.offline_evidence import evidence_headers
from zro_attest.proof_cli import ProofCliError, prove_sp1


def main() -> int:
    parser = argparse.ArgumentParser(description="Check real SP1 coverage binding using a customer-owned observation fixture; reports contain metadata only")
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--collector-digest", required=True)
    parser.add_argument("--model-digest", required=True)
    parser.add_argument("--runtime-digest", required=True)
    parser.add_argument("--command", help="JSON argv array for the real SP1 host; no shell")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = {"status": "FAIL", "acceptance_level": "sp1-coverage-binding", "independent_customer_environment": False, "production_acceptance": "BLOCKED"}
    try:
        for digest in (args.collector_digest, args.model_digest, args.runtime_digest):
            validate_digest(digest)
        with args.fixture.open("rb") as stream:
            fixture = decode_json_object(stream.read(32 * 1024 * 1024 + 1), limit=32 * 1024 * 1024)
        command = json.loads(args.command) if args.command else None
        trusted = {"model_manifest_digest": args.model_digest, "runtime_manifest_digest": args.runtime_digest, "collector_binary_digest": args.collector_digest}
        coverage = CoverageEnvelope.from_dict(fixture["coverage"])
        request_digest = request_commitment(fixture["request"], fixture["nonce"])
        counters = ObservedCompletion(fixture["body"], request_digest, response_commitment(fixture["body"]), "linux-request-v1", True, coverage.dropped_events, UnixCollectorProvider._counters(coverage), coverage).require_complete(request_digest, expected_collector_digest=args.collector_digest)
        value, body = prepare_sp1_input(args.model_digest, args.runtime_digest, fixture["request"], fixture["nonce"], response_body=fixture["body"], audit_overrides=counters, coverage=fixture["coverage"])
        bundle = prove_sp1(value, command=command)
        headers, _, bundle = finish_sp1_exchange(value, body, bundle, coverage=fixture["coverage"])
        expected = RequestContext(value["nonce"], value["request_commitment"], value["policy_version"])
        check_sp1_exchange(headers, bundle, trusted, expected, response_body=body, verifier_command=command)
        rejected = []
        changed = copy.deepcopy(bundle)
        changed["coverage"]["kernel_release"] += "-substituted"
        try:
            check_sp1_exchange(evidence_headers(changed), changed, trusted, expected, response_body=body, verifier_command=command)
        except VerificationError:
            rejected.append("coverage_substitution")
        changed["coverage_commitment"] = digest_coverage(changed["coverage"])
        changed_input = {**value, "coverage_commitment": changed["coverage_commitment"]}
        changed["audit_digest"] = digest_audit_input(changed_input)
        try:
            check_sp1_exchange(evidence_headers(changed), changed, trusted, expected, response_body=body, verifier_command=command)
        except VerificationError as error:
            if "SP1 proof verification failed" not in str(error):
                raise ValueError("recomputed substitution must reach and fail real SP1 verification") from error
            rejected.append("coverage_substitution_with_recomputed_digests")
        try:
            check_sp1_exchange(headers, bundle, trusted, expected, response_body={"substitution": True}, verifier_command=command)
        except VerificationError:
            rejected.append("response_substitution")
        changed = copy.deepcopy(bundle)
        changed["coverage"]["network_isolation"]["namespace_inode"] += 1
        changed["coverage_commitment"] = digest_coverage(changed["coverage"])
        changed["audit_digest"] = digest_audit_input({**value, "coverage_commitment":changed["coverage_commitment"]})
        try:
            check_sp1_exchange(evidence_headers(changed), changed, trusted, expected, response_body=body, verifier_command=command)
        except VerificationError as error:
            if "SP1 proof verification failed" not in str(error):
                raise ValueError("namespace substitution must fail real SP1 verification") from error
            rejected.append("network_namespace_substitution_with_recomputed_digests")
        if set(rejected) != {"coverage_substitution", "coverage_substitution_with_recomputed_digests", "response_substitution", "network_namespace_substitution_with_recomputed_digests"}:
            raise ValueError("tampering was not rejected")
        report.update(status="PASS", bundle_version=bundle["bundle_version"], proof_system=bundle["proof_system"], guest_program_id=bundle["guest_program_id"], collector_binary_digest=args.collector_digest, coverage_commitment=bundle["coverage_commitment"], audit_digest=bundle["audit_digest"], request_digest=value["request_commitment"], response_digest=value["response_commitment"], real_sp1_prove=True, real_sp1_verify=True, rejected_cases=rejected)
    except (OSError, ValueError, TypeError, KeyError, ProofCliError, ObservationError) as error:
        report["failure_type"] = type(error).__name__
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
