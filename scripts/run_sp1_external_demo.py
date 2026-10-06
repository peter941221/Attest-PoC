from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.collector import collect_external_observation
from inference_service.service import build_sp1_exchange
from zro_attest.proof_cli import ProofCliError


PAYLOAD = {
    "model": "zro-poc",
    "messages": [{"role": "user", "content": "external-audit-demo"}],
    "stream": False,
}


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "safe"
    command_json = os.environ.get("ZRO_SP1_PROOF_COMMAND")
    if not command_json:
        print("BLOCKED: set ZRO_SP1_PROOF_COMMAND to the SP1 host CLI command", file=sys.stderr)
        return 2
    command = json.loads(command_json)
    observation = collect_external_observation([sys.executable, "scripts/audit_probe.py", mode])
    try:
        observation.require_success()
    except RuntimeError as error:
        print("OBSERVATION_UNKNOWN: probe failed")
        return 1
    overrides = observation.as_audit_overrides()
    has_violation = any((
        observation.persistent_disk_writes > 0,
        observation.network_egress_violations > 0,
        observation.request_body_logged,
        observation.response_body_logged,
    ))
    print(f"external_observation mode={mode} overrides={json.dumps(overrides, sort_keys=True)}")
    try:
        headers, _, bundle = build_sp1_exchange(
            "sha256:" + "a" * 64,
            "sha256:" + "b" * 64,
            PAYLOAD,
            "ab" * 32,
            audit_overrides=overrides,
            verifier_command=command,
        )
    except ProofCliError as error:
        print(f"{error.code}: {error}")
        return 0 if has_violation and error.code == "POLICY_REJECTED" else 1
    except ValueError:
        print("INVALID_PROOF: bundle binding mismatch")
        return 1
    if has_violation:
        print("SP1_REJECTED: backend returned ready for externally observed policy violation")
        return 1
    print(f"SP1_READY: proof_id={bundle['proof_id']} proof_system={headers['X-Zro-Proof-System']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

