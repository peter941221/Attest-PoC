from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.collector import collect_external_observation


MODES = ("safe", "disk", "egress", "logging")


def run() -> int:
    print("Zro external audit demo")
    print("=======================")
    for mode in MODES:
        observation = collect_external_observation([sys.executable, "scripts/audit_probe.py", mode])
        violations = observation.persistent_disk_writes > 0 or observation.network_egress_violations > 0 or observation.request_body_logged or observation.response_body_logged
        result = "REJECT" if violations else "PASS"
        print(f"{mode:7} | {result:6} | disk={observation.persistent_disk_writes} egress={observation.network_egress_violations} request_log={observation.request_body_logged} response_log={observation.response_body_logged}")
    print()
    print("Interpretation: PASS means no violation was observed; REJECT means the external evidence must not produce a ready proof.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())

