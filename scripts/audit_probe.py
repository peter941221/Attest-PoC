from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "safe"
    sandbox = Path(os.environ["ZRO_AUDIT_SANDBOX"])
    if mode == "disk":
        (sandbox / "unexpected.txt").write_text("probe data", encoding="utf-8")
    elif mode == "egress":
        print("zro-egress: 1")
    elif mode == "network":
        try:
            with socket.create_connection(("203.0.113.7", 9), timeout=0.2):
                pass
        except OSError:
            pass
    elif mode == "child":
        subprocess.run([sys.executable, "-c", "pass"], check=True)
    elif mode == "logging":
        print("request-body: sensitive-demo-payload")
        print("response-body: sensitive-demo-result")
    elif mode != "safe":
        raise SystemExit(f"unknown probe mode: {mode}")
    print(f"probe-mode: {mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
