from __future__ import annotations

import asyncio
import glob
import json
import time
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from audit_harness.provider import CoverageEnvelope, ObservedCompletion
from zro_attest.canonical import response_commitment


_TRACE_LINE = re.compile(r"^(?P<timestamp>(?:(?:\d+:){2}\d+(?:\.\d+)?|\d+\.\d+))\s+(?P<syscall>[a-zA-Z0-9_]+)\((?P<body>.*)\)\s+=\s+(?P<result>-?\d+)")
_TRACE_LIFECYCLE = re.compile(r"^(?:(?:(?:\d+:){2}\d+\.\d+)\s+)?(?:--- .* ---|\+\+\+ .* \+\+\+|<\.\.\..*|strace: Process \d+ attached)$")
_INET_LOOPBACK = ("127.0.0.1", "::1")
_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def _parse_timestamp(value: str) -> float:
    if ":" not in value:
        return float(value)
    hours, minutes, seconds = value.split(":", 2)
    return int(hours) * 3600 + int(minutes) * 60 + float(seconds)


class StraceObservationError(RuntimeError):
    pass


@dataclass(frozen=True)
class TraceEvent:
    timestamp: float
    syscall: str
    body: str
    result: int


@dataclass(frozen=True)
class StraceEvidence:
    events: tuple[TraceEvent, ...]
    parse_errors: int
    truncated: bool

    @property
    def external_connections(self) -> int:
        return sum(
            event.syscall == "connect"
            and "AF_UNIX" not in event.body
            and not any(address in event.body for address in _INET_LOOPBACK)
            for event in self.events
        )

    @property
    def network_connections(self) -> int:
        return sum(
            event.syscall == "connect"
            and "AF_UNIX" not in event.body
            for event in self.events
        )

    @property
    def suspicious_file_opens(self) -> int:
        return sum(
            event.syscall in {"open", "openat", "creat"}
            and any(flag in event.body for flag in _WRITE_FLAGS)
            for event in self.events
        )


def parse_trace(data: bytes, *, limit: int = 4 * 1024 * 1024) -> StraceEvidence:
    truncated = len(data) > limit or (bool(data) and not data.endswith(b"\n"))
    if truncated:
        data = data[:limit]
    events: list[TraceEvent] = []
    parse_errors = 0
    for raw_line in data.splitlines():
        line = raw_line.decode("utf-8", errors="replace")
        match = _TRACE_LINE.match(line)
        if match is None:
            if _TRACE_LIFECYCLE.match(line.strip()):
                continue
            if line.strip():
                parse_errors += 1
            continue
        events.append(
            TraceEvent(
                timestamp=_parse_timestamp(match.group("timestamp")),
                syscall=match.group("syscall"),
                body=match.group("body"),
                result=int(match.group("result")),
            )
        )
    return StraceEvidence(tuple(events), parse_errors, truncated)


class StraceMetadataProvider:
    """Conservative adapter for an externally managed strace process.

    The current metadata-only trace filter does not include write/send payload
    events or a per-request marker. Therefore this provider intentionally emits
    complete=False. It is useful for diagnostics and policy prechecks, but it
    cannot authorize a strict response by itself.
    """

    def __init__(self, trace_glob: str, *, allow_incomplete: bool = True, marker_path: str | None = None) -> None:
        if not trace_glob:
            raise ValueError("trace_glob must not be empty")
        self.trace_glob = trace_glob
        self.allow_incomplete = allow_incomplete
        self.marker_path = Path(marker_path) if marker_path else None
        self._offsets: dict[str, int] = {}

    def _write_marker(self, phase: str, request_digest: str) -> None:
        if self.marker_path is None:
            return
        self.marker_path.parent.mkdir(parents=True, exist_ok=True)
        record = {"phase": phase, "request_digest": request_digest, "timestamp": time.time()}
        with self.marker_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")

    def _read_delta(self) -> StraceEvidence:
        chunks: list[bytes] = []
        next_offsets: dict[str, int] = {}
        for filename in sorted(glob.glob(self.trace_glob)):
            path = Path(filename)
            size = path.stat().st_size
            offset = min(self._offsets.get(filename, 0), size)
            with path.open("rb") as stream:
                stream.seek(offset)
                chunks.append(stream.read())
            next_offsets[filename] = size
        self._offsets = next_offsets
        return parse_trace(b"".join(chunks))

    async def observe(
        self,
        completion: Callable[[], Awaitable[dict[str, Any]]],
        request_digest: str,
    ) -> ObservedCompletion:
        if not request_digest:
            raise StraceObservationError("request digest must not be empty")
        started = time.monotonic()
        self._write_marker("begin", request_digest)
        self._read_delta()
        try:
            body = await completion()
        finally:
            self._write_marker("end", request_digest)
        ended = time.monotonic()
        evidence = self._read_delta()
        tracee_pids = tuple(
            int(Path(filename).name.rsplit(".", 1)[1])
            for filename in sorted(glob.glob(self.trace_glob))
            if Path(filename).name.rsplit(".", 1)[-1].isdigit()
        )
        counters = {
            "persistent_disk_writes": evidence.suspicious_file_opens,
            "network_egress_total": evidence.network_connections,
            "network_egress_allowed": evidence.network_connections - evidence.external_connections,
            "network_egress_violations": evidence.external_connections,
            "request_body_logged": False,
            "response_body_logged": False,
        }
        complete = False
        return ObservedCompletion(
            body=body,
            request_commitment=request_digest,
            response_commitment=response_commitment(body),
            scope="linux-request-v1",
            complete=complete,
            dropped_events=evidence.parse_errors,
            counters=counters,
            coverage=CoverageEnvelope(
                observer_version="observer-envelope-v1",
                request_id=request_digest,
                tracee_pid_set=tracee_pids,
                monotonic_start=started,
                monotonic_end=ended,
                sequence_start=0,
                sequence_end=len(evidence.events),
                dropped_reasons=("request_scope_unproven",),
                coverage_scope=("linux-request-v1",),
                event_source="strace-diagnostic",
            ),
        )

    async def observe_completed(self, body: dict[str, Any], request_digest: str) -> ObservedCompletion:
        started = time.monotonic()
        evidence = self._read_delta()
        ended = time.monotonic()
        tracee_pids = tuple(
            int(Path(filename).name.rsplit(".", 1)[1])
            for filename in sorted(glob.glob(self.trace_glob))
            if Path(filename).name.rsplit(".", 1)[-1].isdigit()
        )
        counters = {
            "persistent_disk_writes": evidence.suspicious_file_opens,
            "network_egress_total": evidence.network_connections,
            "network_egress_allowed": evidence.network_connections - evidence.external_connections,
            "network_egress_violations": evidence.external_connections,
            "request_body_logged": False,
            "response_body_logged": False,
        }
        return ObservedCompletion(
            body=body,
            request_commitment=request_digest,
            response_commitment=response_commitment(body),
            scope="linux-request-v1",
            complete=False,
            dropped_events=evidence.parse_errors,
            counters=counters,
            coverage=CoverageEnvelope(
                observer_version="observer-envelope-v1",
                request_id=request_digest,
                tracee_pid_set=tracee_pids,
                monotonic_start=started,
                monotonic_end=ended,
                sequence_start=0,
                sequence_end=len(evidence.events),
                dropped_reasons=("request_scope_unproven",),
                coverage_scope=("linux-request-v1",),
                event_source="strace-diagnostic",
            ),
        )


async def observe_once(provider: StraceMetadataProvider, body: dict[str, Any], request_digest: str) -> ObservedCompletion:
    async def completion() -> dict[str, Any]:
        await asyncio.sleep(0)
        return body

    return await provider.observe(completion, request_digest)
