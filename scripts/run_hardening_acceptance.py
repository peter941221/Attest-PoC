from __future__ import annotations

import argparse
import base64
import json
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from inference_service.service import build_sp1_exchange, prepare_sp1_input
from proxy.verifier import VerificationError, check_sp1_exchange
from scripts.run_acceptance import default_sp1_command
from zro_attest.audit_v4 import digest_audit_input
from zro_attest.binding import RequestContext
from zro_attest.canonical import decode_json_object
from zro_attest.proof_cli import ProofCliError, run_sp1_cli, verify_sp1


def main() -> int:
    parser = argparse.ArgumentParser(description="Real v0.4 proof and tamper acceptance; never claims complete runtime observation")
    parser.add_argument("--report", type=Path, default=Path("004-hardening-results.json"))
    parser.add_argument("--sglang-url")
    arguments = parser.parse_args()
    report = {"bundle_version": "0.4.0", "proof_system_version": "6.8.1", "protocol_result": "FAIL", "overall_result": "BLOCKED_OBSERVER", "observation_scope": "controlled-audit-input", "observation_complete": False, "cases": []}
    started = time.monotonic()
    try:
        command = default_sp1_command()
        payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "Reply with OK."}], "stream": False}
        body = {"choices": [{"message": {"content": "controlled-demo"}}]}
        if arguments.sglang_url:
            if arguments.sglang_url not in {"http://127.0.0.1:30000", "http://localhost:30000"}:
                raise ValueError("Only the local controlled model server is allowed")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            request = urllib.request.Request(arguments.sglang_url + "/v1/chat/completions", data=json.dumps({**payload, "model": "Qwen2.5-0.5B-Instruct", "max_tokens": 8}).encode(), headers={"Content-Type": "application/json"})
            inference_started = time.monotonic()
            with opener.open(request, timeout=120) as response:
                body = decode_json_object(response.read(2 * 1024 * 1024 + 1))
            report["real_inference_seconds"] = round(time.monotonic() - inference_started, 3)
            report["real_response_received"] = isinstance(body.get("choices"), list)
            if not report["real_response_received"]:
                raise ValueError("Invalid real model response")
        context = RequestContext.create(payload)
        trusted = {"model_manifest_digest": "sha256:" + "a" * 64, "runtime_manifest_digest": "sha256:" + "b" * 64}
        proof_started = time.monotonic()
        headers, body, bundle = build_sp1_exchange(trusted["model_manifest_digest"], trusted["runtime_manifest_digest"], payload, context.nonce, audit_overrides={"persistent_disk_writes": 0, "network_egress_violations": 0, "request_body_logged": False, "response_body_logged": False}, verifier_command=command, response_body=body)
        report["proof_seconds"] = round(time.monotonic() - proof_started, 3)
        verify_started = time.monotonic()
        check_sp1_exchange(headers, bundle, trusted, context, response_body=body, verifier_command=command)
        report["verify_seconds"] = round(time.monotonic() - verify_started, 3)
        report["guest_program_id"] = bundle["guest_program_id"]
        report["proof_size_bytes"] = len(base64.b64decode(bundle["proof_bytes"], validate=True))
        report["cases"].append({"case": "safe_real_proof", "result": "PASS"})
        changes = {
            "timestamp_renewal": {"issued_at": bundle["issued_at"] + 1, "expires_at": bundle["expires_at"] + 1},
            "response_fingerprint": {"response_commitment": "sha256:" + "e" * 64},
            "request_fingerprint": {"request_commitment": "sha256:" + "e" * 64},
            "audit_fingerprint": {"audit_digest": "sha256:" + "e" * 64},
            "legacy_version": {"bundle_version": "0.3.0"},
            "corrupt_proof": {"proof_bytes": "broken"},
        }
        for name, replacement in changes.items():
            try:
                verify_sp1({**bundle, **replacement}, command=command)
            except ProofCliError as error:
                if error.code != "INVALID_PROOF":
                    raise
                report["cases"].append({"case": name, "result": "REJECTED", "reason": error.code})
            else:
                raise ValueError("Verifier accepted tampering")
        try:
            check_sp1_exchange(headers, bundle, trusted, context, response_body={"choices": []}, verifier_command=command)
        except VerificationError:
            report["cases"].append({"case": "response_body_substitution", "result": "REJECTED"})
        else:
            raise ValueError("Proxy binding accepted a substituted response")
        value, _ = prepare_sp1_input(trusted["model_manifest_digest"], trusted["runtime_manifest_digest"], payload, context.nonce, response_body=body, audit_overrides={})
        guest_changes = {"disk_write": {"persistent_disk_writes": 1}, "egress": {"network_egress_total": 1, "network_egress_violations": 1}, "logging": {"request_body_logged": True}, "invalid_window": {"expires_at": value["issued_at"]}, "digest_mismatch": {"audit_digest": "sha256:" + "e" * 64}}
        for name, replacement in guest_changes.items():
            changed = {**value, **replacement}
            if name != "digest_mismatch":
                changed["audit_digest"] = digest_audit_input(changed)
            try:
                run_sp1_cli(changed, command=command + ["--execute"])
            except ProofCliError as error:
                if error.code != "POLICY_REJECTED":
                    raise
                report["cases"].append({"case": "guest_" + name, "result": "REJECTED", "reason": error.code})
            else:
                raise ValueError("Guest accepted invalid audit input")
        report["protocol_result"] = "PASS"
    except (ProofCliError, VerificationError, ValueError, OSError) as error:
        report["failure_category"] = error.code if isinstance(error, ProofCliError) else "VALIDATION_OR_ENVIRONMENT_FAILURE"
        report["overall_result"] = "FAIL"
    report["total_seconds"] = round(time.monotonic() - started, 3)
    arguments.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    print("PROTOCOL_ACCEPTANCE: " + report["protocol_result"])
    print("OVERALL_HARDENING: " + report["overall_result"])
    return 2 if report["protocol_result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
