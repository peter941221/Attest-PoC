from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zro_attest.netlink_guard import inspect_netlink_guard_readiness


def main() -> int:
    parser = argparse.ArgumentParser(description="Read active BPF LSM state without changing the kernel or claiming attach success")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = inspect_netlink_guard_readiness()
    if args.report:
        args.report.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["bpf_lsm_active"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
