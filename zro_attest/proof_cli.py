from __future__ import annotations

import json
import asyncio
import os
import signal
import shutil
import subprocess
from contextlib import suppress
from typing import Any, Mapping, Sequence


class ProofCliError(RuntimeError):
    """Raised when the Rust SP1 CLI cannot prove or verify a bundle."""

    def __init__(self, message: str, *, code: str = "BACKEND_UNAVAILABLE"):
        super().__init__(message)
        self.code = code


def _command_from_environment() -> list[str]:
    configured = os.environ.get("ZRO_SP1_PROOF_COMMAND")
    if not configured:
        raise ProofCliError("ZRO_SP1_PROOF_COMMAND is not configured")
    try:
        command = json.loads(configured)
    except ValueError as error:
        raise ProofCliError("Invalid proof command configuration") from error
    if not isinstance(command, list) or not command or not all(isinstance(item, str) and item for item in command):
        raise ProofCliError("ZRO_SP1_PROOF_COMMAND must be a JSON string array")
    return command


def resolve_proof_command(command: Sequence[str] | None = None) -> list[str]:
    selected = _command_from_environment() if command is None else command
    if isinstance(selected, str) or not selected or any(not isinstance(part, str) or not part for part in selected):
        raise ProofCliError("Invalid proof command configuration")
    argv = list(selected)
    if shutil.which(argv[0]) is None:
        raise ProofCliError("Proof executable is unavailable")
    return argv


def run_sp1_cli(payload: Mapping[str, Any], *, verify: bool = False, command: Sequence[str] | None = None, timeout: float = 300.0) -> dict[str, Any]:
    return asyncio.run(run_sp1_cli_async(payload, verify=verify, command=command, timeout=timeout, allow_wsl=True))


async def _read_limited(stream: asyncio.StreamReader, limit: int) -> bytes:
    result = bytearray()
    while chunk := await stream.read(65536):
        result.extend(chunk)
        if len(result) > limit:
            raise ProofCliError("Proof CLI output exceeds capacity", code="OUTPUT_LIMIT")
    return bytes(result)


async def _terminate(process: asyncio.subprocess.Process) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif process.returncode is None:
        killer = await asyncio.create_subprocess_exec("taskkill.exe", "/PID", str(process.pid), "/T", "/F", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        await killer.wait()
    await process.wait()


async def _drain(stream: asyncio.StreamReader) -> None:
    while await stream.read(65536):
        pass


async def run_sp1_cli_async(payload: Mapping[str, Any], *, verify: bool = False, command: Sequence[str] | None = None, timeout: float = 240.0, allow_wsl: bool = False) -> dict[str, Any]:
    argv = resolve_proof_command(command)
    if verify:
        argv.append("--verify")
    if os.name == "nt" and os.path.basename(argv[0]).lower() in {"wsl", "wsl.exe"} and not allow_wsl:
        raise ProofCliError("Run cancellable proof workers natively inside Linux/WSL, not through a Windows WSL launcher")
    options = {"start_new_session": True} if os.name == "posix" else {"creationflags": subprocess.CREATE_NO_WINDOW}
    try:
        process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **options)
    except OSError as error:
        raise ProofCliError("Proof CLI could not start") from error
    tasks = []
    try:
        async def send_input() -> None:
            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
            if len(encoded) > 32 * 1024 * 1024:
                raise ProofCliError("Proof CLI input exceeds capacity", code="INVALID_PROOF")
            process.stdin.write(encoded)
            try:
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            process.stdin.close()
        tasks = [asyncio.create_task(send_input()), asyncio.create_task(_read_limited(process.stdout, 32 * 1024 * 1024)), asyncio.create_task(_read_limited(process.stderr, 64 * 1024))]
        async with asyncio.timeout(timeout):
            _, stdout, _ = await asyncio.gather(*tasks)
            await process.wait()
    except BaseException as error:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        process.stdin.close()
        await asyncio.wait_for(asyncio.gather(_terminate(process), _drain(process.stdout), _drain(process.stderr)), timeout=5)
        with suppress(BrokenPipeError, ConnectionResetError):
            await process.stdin.wait_closed()
        if isinstance(error, TimeoutError):
            raise ProofCliError("Proof CLI exceeded its deadline", code="TIMEOUT") from error
        raise
    finally:
        if os.name == "posix":
            await _terminate(process)
    if process.returncode != 0:
        code = "BACKEND_UNAVAILABLE"
        try:
            reported = json.loads(stdout).get("error_code")
            if reported == "POLICY_REJECTED" and process.returncode == 3 and not verify:
                code = reported
            elif reported == "INVALID_PROOF" and process.returncode == 4 and verify:
                code = reported
        except (ValueError, AttributeError):
            pass
        raise ProofCliError("Proof CLI rejected input" if code == "POLICY_REJECTED" else "Proof CLI failed", code=code)
    try:
        result = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise ProofCliError("SP1 CLI returned invalid JSON") from error
    if not isinstance(result, dict):
        raise ProofCliError("SP1 CLI returned a non-object JSON value")
    return result


async def prove_sp1_async(audit_input: Mapping[str, Any], *, command: Sequence[str] | None = None) -> dict[str, Any]:
    bundle = await run_sp1_cli_async(audit_input, command=command)
    if bundle.get("proof_status") != "ready":
        raise ProofCliError("SP1 CLI did not return a ready bundle", code="INVALID_PROOF")
    return bundle


async def verify_sp1_async(bundle: Mapping[str, Any], *, command: Sequence[str] | None = None) -> None:
    result = await run_sp1_cli_async(bundle, verify=True, command=command)
    if result.get("verified") is not True or result.get("proof_id") != bundle.get("proof_id"):
        raise ProofCliError("SP1 verifier did not confirm the proof identity")


def prove_sp1(audit_input: Mapping[str, Any], *, command: Sequence[str] | None = None, timeout: float = 300.0) -> dict[str, Any]:
    bundle = run_sp1_cli(audit_input, command=command, timeout=timeout)
    if bundle.get("proof_status") != "ready":
        raise ProofCliError("SP1 CLI did not return a ready bundle")
    return bundle


def verify_sp1(bundle: Mapping[str, Any], *, command: Sequence[str] | None = None, timeout: float = 300.0) -> None:
    result = run_sp1_cli(bundle, verify=True, command=command, timeout=timeout)
    if result.get("verified") is not True or result.get("proof_id") != bundle.get("proof_id"):
        raise ProofCliError("SP1 verifier did not confirm the proof")
