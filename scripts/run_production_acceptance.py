from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str], environment: dict[str, str] | None = None) -> int:
    print("$ " + " ".join(command))
    return subprocess.run(command, cwd=ROOT, env=environment, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the dedicated Linux controlled-production acceptance gate")
    parser.add_argument("--report", type=Path, default=ROOT / "production-acceptance.json")
    parser.add_argument("--skip-python", action="store_true")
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
        benchmark_report = os.environ.get("ZRO_BENCHMARK_REPORT", "")
        if benchmark_report:
            try:
                benchmark = json.loads(Path(benchmark_report).read_text(encoding="utf-8"))
                checks.append(("performance", 0 if benchmark.get("status") == "PASS" else 2))
            except (OSError, ValueError):
                checks.append(("performance", 2))
        else:
            checks.append(("performance", 2))
            report["reason"] = "ZRO_BENCHMARK_REPORT must point to a passing collector overhead report"
        report["checks"] = [{"name": name, "returncode": code} for name, code in checks]
        report["status"] = "PASS" if all(code == 0 for _, code in checks) else "FAIL"
        if report["status"] != "PASS":
            report["reason"] = "one or more production acceptance checks failed"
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
