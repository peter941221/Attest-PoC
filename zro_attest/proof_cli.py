from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Mapping, Sequence


class ProofCliError(RuntimeError):
    """Raised when the Rust SP1 CLI cannot prove or verify a bundle."""


def _command_from_environment() -> list[str]:
    configured = os.environ.get("ZRO_SP1_PROOF_COMMAND")
    if not configured:
        raise ProofCliError("ZRO_SP1_PROOF_COMMAND is not configured")
    command = json.loads(configured)
    if not isinstance(command, list) or not command or not all(isinstance(item, str) and item for item in command):
        raise ProofCliError("ZRO_SP1_PROOF_COMMAND must be a JSON string array")
    return command


def run_sp1_cli(payload: Mapping[str, Any], *, verify: bool = False, command: Sequence[str] | None = None, timeout: float = 300.0) -> dict[str, Any]:
    argv = list(command or _command_from_environment())
    if verify:
        argv.append("--verify")
    try:
        completed = subprocess.run(
            argv,
            input=json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProofCliError(f"SP1 CLI invocation failed: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "unknown SP1 CLI failure"
        raise ProofCliError(detail)
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise ProofCliError("SP1 CLI returned invalid JSON") from error
    if not isinstance(result, dict):
        raise ProofCliError("SP1 CLI returned a non-object JSON value")
    return result


def prove_sp1(audit_input: Mapping[str, Any], *, command: Sequence[str] | None = None, timeout: float = 300.0) -> dict[str, Any]:
    bundle = run_sp1_cli(audit_input, command=command, timeout=timeout)
    if bundle.get("proof_status") != "ready":
        raise ProofCliError("SP1 CLI did not return a ready bundle")
    return bundle


def verify_sp1(bundle: Mapping[str, Any], *, command: Sequence[str] | None = None, timeout: float = 300.0) -> None:
    result = run_sp1_cli(bundle, verify=True, command=command, timeout=timeout)
    if result.get("verified") is not True:
        raise ProofCliError("SP1 verifier did not confirm the proof")
