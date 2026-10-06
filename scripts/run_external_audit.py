from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.collector import collect_external_observation, dump_observation


def main() -> int:
    parser = argparse.ArgumentParser(description="Run an independent Zro audit probe")
    parser.add_argument("mode", choices=("safe", "disk", "egress", "logging"))
    arguments = parser.parse_args()
    observation = collect_external_observation([sys.executable, "scripts/audit_probe.py", arguments.mode])
    print(dump_observation(observation))
    return 0 if observation.exit_code == 0 else observation.exit_code


if __name__ == "__main__":
    raise SystemExit(main())

