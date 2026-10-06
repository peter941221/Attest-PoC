from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import signal
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

from audit_harness.strace_provider import StraceEvidence, parse_trace


@dataclass(frozen=True)
class StraceRunObservation:
    command: tuple[str, ...]
    exit_code: int
    timed_out: bool
    network_connections: int
    external_connections: int
    suspicious_file_opens: int
    child_process_execs: int
    stdout_digest: str
    stderr_digest: str
    request_body_logged: bool
    response_body_logged: bool
    parse_errors: int
    trace_truncated: bool
    tracee_pid_set: tuple[int, ...]
    monotonic_start: float
    monotonic_end: float
    sequence_end: int

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _contains(data: bytes, marker: str) -> bool:
    return marker.encode("ascii") in data.lower()


def _child_process_execs(evidence: StraceEvidence) -> int:
    return sum(event.syscall == "execve" and event.result == 0 for event in evidence.events) - 1


def run_strace_command(command: Sequence[str], *, timeout_seconds: float = 30.0) -> StraceRunObservation:
    if not command:
        raise ValueError("command must not be empty")
    if sys.platform != "linux":
        raise RuntimeError("Linux strace is required")
    strace = shutil.which("strace")
    if strace is None:
        raise RuntimeError("strace is not installed")
    with tempfile.TemporaryDirectory(prefix="zro-strace-run-") as directory:
        root = Path(directory)
        prefix = root / "trace"
        environment = os.environ.copy()
        sandbox = root / "sandbox"
        sandbox.mkdir()
        environment["ZRO_AUDIT_SANDBOX"] = str(sandbox)
        stdout_path = root / "stdout"
        stderr_path = root / "stderr"
        stdout_stream = stdout_path.open("wb")
        stderr_stream = stderr_path.open("wb")
        monotonic_start = time.monotonic()
        process = subprocess.Popen(
            [strace, "-ff", "-tt", "-T", "-qq", "-e", "trace=connect,bind,listen,accept,accept4,execve,clone,fork,vfork,openat,creat,unlink,unlinkat,rename,renameat,renameat2", "-o", str(prefix), *command],
            env=environment,
            stdout=stdout_stream,
            stderr=stderr_stream,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        finally:
            stdout_stream.close()
            stderr_stream.close()
        monotonic_end = time.monotonic()
        stdout = stdout_path.read_bytes()[: 1024 * 1024]
        stderr = stderr_path.read_bytes()[: 1024 * 1024]
        trace_paths = sorted(root.glob("trace.*"))
        trace_limit = 4 * 1024 * 1024
        evidences = [parse_trace(path.read_bytes()[:trace_limit]) for path in trace_paths]
        evidence = StraceEvidence(
            events=tuple(event for item in evidences for event in item.events),
            parse_errors=sum(item.parse_errors for item in evidences),
            truncated=any(item.truncated for item in evidences),
        )
        trace_truncated = any(path.stat().st_size > trace_limit for path in trace_paths)
        tracee_pid_set = tuple(
            int(path.name.rsplit(".", 1)[1])
            for path in trace_paths
            if path.name.rsplit(".", 1)[-1].isdigit()
        )
        return StraceRunObservation(
            command=tuple(command),
            exit_code=process.returncode,
            timed_out=timed_out,
            network_connections=evidence.network_connections,
            external_connections=evidence.external_connections,
            suspicious_file_opens=evidence.suspicious_file_opens,
            child_process_execs=max(0, _child_process_execs(evidence)),
            stdout_digest=_digest(stdout),
            stderr_digest=_digest(stderr),
            request_body_logged=_contains(stdout, "request-body:") or _contains(stderr, "request-body:"),
            response_body_logged=_contains(stdout, "response-body:") or _contains(stderr, "response-body:"),
            parse_errors=evidence.parse_errors,
            trace_truncated=evidence.truncated or trace_truncated,
            tracee_pid_set=tracee_pid_set,
            monotonic_start=monotonic_start,
            monotonic_end=monotonic_end,
            sequence_end=len(evidence.events),
        )
