from __future__ import annotations

import os
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class EventSourceStatus:
    name: str
    available: bool
    permissioned: bool
    reason: str

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _tracefs_available() -> bool:
    candidates = (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))
    for path in candidates:
        try:
            if path.is_dir() and os.access(path, os.R_OK):
                return True
        except OSError:
            continue
    return False


def probe_linux_event_sources() -> tuple[EventSourceStatus, ...]:
    auditctl = shutil.which("auditctl")
    bpftrace = shutil.which("bpftrace")
    tracefs = _tracefs_available()
    return (
        EventSourceStatus(
            name="linux-audit",
            available=auditctl is not None,
            permissioned=False,
            reason="auditctl is installed; rule activation is intentionally not attempted" if auditctl else "auditctl is not installed",
        ),
        EventSourceStatus(
            name="ebpf-tracefs",
            available=bpftrace is not None and tracefs,
            permissioned=False,
            reason="bpftrace and readable tracefs are present; attachment is intentionally not attempted" if bpftrace and tracefs else "bpftrace or readable tracefs is unavailable",
        ),
    )
