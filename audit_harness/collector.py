from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence


SENSITIVE_MARKERS = ("request-body:", "response-body:", "authorization:")


@dataclass(frozen=True)
class ExternalAuditObservation:
    """Evidence collected outside the process under test.

    This is an observation, not a kernel-level proof. It is deliberately kept
    separate from the service's own audit summary so the demo can show the
    trust boundary explicitly.
    """

    persistent_disk_writes: int
    network_egress_total: int
    network_egress_allowed: int
    network_egress_violations: int
    request_body_logged: bool
    response_body_logged: bool
    exit_code: int
    stdout_digest: str
    stderr_digest: str

    def require_success(self) -> None:
        if self.exit_code != 0:
            raise RuntimeError(f"external audit probe exited with code {self.exit_code}")
    def as_audit_overrides(self) -> dict[str, object]:
        return {
            "persistent_disk_writes": self.persistent_disk_writes,
            "network_egress_violations": self.network_egress_violations,
            "request_body_logged": self.request_body_logged,
            "response_body_logged": self.response_body_logged,
        }


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _contains_sensitive_marker(data: bytes, marker: str) -> bool:
    return marker.encode("ascii") in data.lower()


def collect_external_observation(command: Sequence[str], *, timeout_seconds: float = 10.0) -> ExternalAuditObservation:
    """Run and observe a probe in an isolated temporary directory.

    The collector only treats files created under the probe directory as
    observable persistent writes. Network counters are conservative: this
    portable collector cannot see arbitrary kernel traffic, so it reports zero
    unless the probe emits an explicit `zro-egress: N` marker.
    """

    if not command:
        raise ValueError("probe command must not be empty")
    with tempfile.TemporaryDirectory(prefix="zro-audit-") as temporary_directory:
        sandbox = Path(temporary_directory)
        environment = os.environ.copy()
        environment["ZRO_AUDIT_SANDBOX"] = str(sandbox)
        completed = subprocess.run(
            list(command),
            env=environment,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        stdout = completed.stdout
        stderr = completed.stderr
        marker_text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
        egress_total = 0
        for line in marker_text.splitlines():
            if line.startswith("zro-egress:"):
                egress_total = int(line.split(":", 1)[1].strip())
                break
        persistent_files = [path for path in sandbox.rglob("*") if path.is_file()]
        return ExternalAuditObservation(
            persistent_disk_writes=len(persistent_files),
            network_egress_total=egress_total,
            network_egress_allowed=0,
            network_egress_violations=egress_total,
            request_body_logged=_contains_sensitive_marker(stdout, "request-body:") or _contains_sensitive_marker(stderr, "request-body:"),
            response_body_logged=b"response-body:" in stdout.lower() or b"response-body:" in stderr.lower(),
            exit_code=completed.returncode,
            stdout_digest=_digest(stdout),
            stderr_digest=_digest(stderr),
        )


def dump_observation(observation: ExternalAuditObservation) -> str:
    return json.dumps(asdict(observation), sort_keys=True, indent=2)

