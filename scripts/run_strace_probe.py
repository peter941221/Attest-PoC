from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.strace_runner import run_strace_command


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a bounded metadata-only strace probe")
    parser.add_argument("mode", choices=("safe", "disk", "network", "logging", "child"))
    parser.add_argument("--timeout", type=float, default=30.0)
    arguments = parser.parse_args()
    result = run_strace_command([sys.executable, "scripts/audit_probe.py", arguments.mode], timeout_seconds=arguments.timeout)
    print(json.dumps(result.as_dict(), sort_keys=True, indent=2))
    violation = result.suspicious_file_opens or result.external_connections or result.child_process_execs or result.request_body_logged or result.response_body_logged
    evidence_quality_failure = result.timed_out or result.parse_errors or result.trace_truncated or result.exit_code != 0
    return 0 if arguments.mode == "safe" and not violation and not evidence_quality_failure else 2


if __name__ == "__main__":
    raise SystemExit(main())
