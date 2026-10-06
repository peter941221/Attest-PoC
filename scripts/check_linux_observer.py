from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.linux_feasibility import assess_linux_observation


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Linux observer feasibility assessment; never elevates privileges")
    parser.add_argument("--sglang-pid", type=int)
    parser.add_argument("--sglang-url")
    parser.add_argument("--report", type=Path)
    arguments = parser.parse_args()
    if arguments.sglang_url and arguments.sglang_pid is None:
        parser.error("A target PID is required for the IO feasibility comparison")
    if arguments.sglang_url and arguments.sglang_url not in {"http://127.0.0.1:30000", "http://localhost:30000"}:
        parser.error("The feasibility request is limited to the local controlled model server")
    report = assess_linux_observation(sglang_pid=arguments.sglang_pid, sglang_url=arguments.sglang_url)
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if arguments.report is not None:
        arguments.report.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
