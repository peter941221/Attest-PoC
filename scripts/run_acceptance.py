from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def default_sp1_command() -> list[str]:
    configured = os.environ.get("ZRO_SP1_PROOF_COMMAND")
    if configured:
        command = json.loads(configured)
        if not isinstance(command, list) or not command or not all(isinstance(item, str) and item for item in command):
            raise ValueError("ZRO_SP1_PROOF_COMMAND must be a JSON string array")
        return command
    release_binary = ROOT / "proof_service" / "target" / "release" / "proof-host"
    if not release_binary.exists():
        raise FileNotFoundError("release SP1 host binary is missing; build proof_service first")
    if os.name == "nt":
        wsl_path = subprocess.run(["wsl", "-e", "wslpath", "-a", str(release_binary)], capture_output=True, text=True, check=True).stdout.strip()
        return ["wsl", "-e", "bash", "-lc", wsl_path]
    return [str(release_binary)]


def run(command: list[str], *, environment: dict[str, str] | None = None) -> int:
    print("$ " + " ".join(command))
    completed = subprocess.run(command, cwd=ROOT, env=environment, check=False)
    return completed.returncode


def main() -> int:
    print("Zro Attest PoC acceptance")
    print("=========================")
    if run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]) != 0:
        return 1
    if run([sys.executable, "scripts/run_demo.py"]) != 0:
        return 1
    try:
        sp1_command = default_sp1_command()
    except (OSError, ValueError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 2
    environment = os.environ.copy()
    environment["ZRO_SP1_PROOF_COMMAND"] = json.dumps(sp1_command)
    for mode in ("safe", "disk", "egress", "logging"):
        if run([sys.executable, "scripts/run_sp1_external_demo.py", mode], environment=environment) != 0:
            return 1
    if run([sys.executable, "scripts/check_docker_runtime.py"]) != 0:
        return 1
    print("ACCEPTANCE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
