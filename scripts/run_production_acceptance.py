from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str], environment: dict[str, str] | None = None) -> int:
    print("$ " + " ".join(command))
    return subprocess.run(command, cwd=ROOT, env=environment, check=False).returncode


PRODUCTION_CASES = {
    "safe": "PASS", "disk": "POLICY_REJECTED", "egress": "POLICY_REJECTED",
    "logging": "POLICY_REJECTED", "fork": "PASS", "thread": "PASS",
    "unowned": "OBSERVATION_UNKNOWN", "overflow": "OBSERVATION_UNKNOWN",
    "collector-crash": "OBSERVATION_UNKNOWN", "collector-restart": "OBSERVATION_UNKNOWN",
    "slow": "OBSERVATION_UNKNOWN", "malformed": "OBSERVATION_UNKNOWN",
    "response-substitution": "PROOF_UNAVAILABLE",
}
CUSTOMER_NEGATIVE_CASES = {
    "manifest-tamper", "collector-substitution", "bpf-substitution", "event-deletion",
    "event-replay", "response-substitution", "response-digest-tamper",
    "collector-digest-tamper", "diagnostic-promotion", "scope-mismatch",
    "unsigned-manifest", "wrong-public-key",
}
IDENTITY_FIELDS = (
    "source_revision", "kernel_release", "btf_fingerprint", "collector_binary_digest",
    "bpf_object_digest", "model_manifest_digest", "runtime_manifest_digest",
)


def validate_matrix(report: dict[str, object]) -> bool:
    if report.get("status") != "PASS" or report.get("acceptance_level") != "controlled-production":
        return False
    if report.get("full_production_matrix_complete") is not True or report.get("event_source") != "ebpf-co-re":
        return False
    cases = report.get("cases")
    if not isinstance(cases, list) or len(cases) != len(PRODUCTION_CASES):
        return False
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            return False
        name = case.get("case")
        if not isinstance(name, str) or name not in PRODUCTION_CASES or name in seen:
            return False
        seen.add(name)
        if case.get("status") != PRODUCTION_CASES[name]:
            return False
        safe = case["status"] == "PASS"
        if type(case.get("http_status")) is not int or case["http_status"] != (200 if safe else 503):
            return False
        if safe:
            if case.get("verification") != "verified" or case.get("proof_system") != "sp1":
                return False
        elif case.get("verification") == "verified" or case.get("response_body_released") is not False:
            return False
    return seen == set(PRODUCTION_CASES)


def validate_performance(report: dict[str, object]) -> bool:
    if report.get("status") != "PASS" or report.get("acceptance_level") != "controlled-model-performance":
        return False
    for field, upper in (("p99_delta_percent", 10), ("collector_cpu_overhead_percent", 5)):
        value = report.get(field)
        if type(value) not in (int, float) or not math.isfinite(value) or value > upper:
            return False
        if field == "collector_cpu_overhead_percent" and value < 0:
            return False
    for field in ("ring_buffer_overflow", "dropped_events", "sequence_gap_count"):
        if type(report.get(field)) is not int or report[field] != 0:
            return False
    requests = report.get("requests")
    warmup = report.get("warmup")
    if type(requests) is not int or requests < 200 or type(warmup) is not int or warmup < 30:
        return False
    return all(report.get(field) is True for field in ("queue_bounded", "same_request_set", "same_proof_mode")) and report.get("complete_envelopes") == requests


def validate_customer_verification(report: dict[str, object]) -> bool:
    if report.get("status") != "PASS" or report.get("acceptance_level") != "offline-customer-verification":
        return False
    required = ("independent_environment", "signature_verified", "pinned_public_key_verified", "all_artifact_digests_verified", "sp1_verified", "normal_bundle_verified")
    if report.get("manifest_version") != "release-manifest-v2" or not all(report.get(field) is True for field in required):
        return False
    rejected = report.get("rejected_cases")
    return isinstance(rejected, list) and all(isinstance(case, str) for case in rejected) and set(rejected) == CUSTOMER_NEGATIVE_CASES


def load_report(path: str) -> dict[str, object]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("acceptance report must be an object")
    return value


def reports_share_identity(reports: list[dict[str, object]]) -> bool:
    identities = [report.get("experiment_identity") for report in reports]
    if not identities or not all(isinstance(identity, dict) for identity in identities):
        return False
    first = identities[0]
    return all(isinstance(first.get(field), str) and bool(first[field]) and all(identity.get(field) == first[field] for identity in identities) for field in IDENTITY_FIELDS)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the dedicated Linux controlled-production acceptance gate")
    parser.add_argument("--report", type=Path, default=ROOT / "production-acceptance.json")
    parser.add_argument("--skip-python", action="store_true")
    parser.add_argument("--strict-http-matrix-report", type=Path, default=os.environ.get("ZRO_STRICT_HTTP_MATRIX_REPORT"))
    args = parser.parse_args()
    report: dict[str, object] = {"status": "BLOCKED", "host": os.name, "checks": []}
    if os.name != "posix":
        report["reason"] = "production eBPF acceptance must run on the dedicated Linux host"
    else:
        checks: list[tuple[str, int]] = []
        if not args.skip_python:
            checks.append(("python", run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])))
        checks.append(("collector-build", run(["bash", "observer_collector/build.sh"])))
        matrix_report = ROOT / "linux-observer-matrix.json"
        checks.append(("observer-matrix", run([sys.executable, "scripts/run_linux_observer_matrix.py", "--report", str(matrix_report)])))
        evidence: list[dict[str, object]] = []
        for name, path, validator in (
            ("full-http-matrix", str(args.strict_http_matrix_report) if args.strict_http_matrix_report else "", validate_matrix),
            ("performance", os.environ.get("ZRO_BENCHMARK_REPORT", ""), validate_performance),
            ("customer-offline-verification", os.environ.get("ZRO_CUSTOMER_VERIFICATION_REPORT", ""), validate_customer_verification),
        ):
            try:
                value = load_report(path) if path else {}
                evidence.append(value)
                checks.append((name, 0 if validator(value) else 2))
            except (OSError, ValueError, TypeError):
                checks.append((name, 2))
        checks.append(("matching-experiment-identity", 0 if reports_share_identity(evidence) else 2))
        report["checks"] = [{"name": name, "returncode": code} for name, code in checks]
        report["status"] = "PASS" if all(code == 0 for _, code in checks) else "FAIL"
        if report["status"] != "PASS":
            if not args.strict_http_matrix_report or not os.environ.get("ZRO_BENCHMARK_REPORT") or not os.environ.get("ZRO_CUSTOMER_VERIFICATION_REPORT"):
                report["status"] = "BLOCKED"
            report["reason"] = "full native HTTP/SP1 matrix, controlled-model performance and independent signed offline verification must all pass for the same release and host"
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    if report["status"] == "PASS":
        print("PRODUCTION_ACCEPTANCE: PASS")
        return 0
    print("PRODUCTION_ACCEPTANCE: " + str(report["status"]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
