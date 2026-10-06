from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "safe"
    sandbox = Path(os.environ["ZRO_AUDIT_SANDBOX"])
    if mode == "disk":
        (sandbox / "unexpected.txt").write_text("probe data", encoding="utf-8")
    elif mode == "egress":
        print("zro-egress: 1")
    elif mode == "logging":
        print("request-body: sensitive-demo-payload")
        print("response-body: sensitive-demo-result")
    elif mode != "safe":
        raise SystemExit(f"unknown probe mode: {mode}")
    print(f"probe-mode: {mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
