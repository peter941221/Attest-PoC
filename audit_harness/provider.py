from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Awaitable, Callable, Protocol

from zro_attest.canonical import response_commitment


class ObservationError(RuntimeError):
    pass


@dataclass(frozen=True)
class CoverageEnvelope:
    observer_version: str
    request_id: str
    tracee_pid_set: tuple[int, ...]
    monotonic_start: float
    monotonic_end: float
    sequence_start: int
    sequence_end: int
    dropped_reasons: tuple[str, ...]
    coverage_scope: tuple[str, ...]
    event_source: str = "unspecified"
    heartbeat_count: int = 0
    overflow_count: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "observer_version": self.observer_version,
            "request_id": self.request_id,
            "tracee_pid_set": list(self.tracee_pid_set),
            "monotonic_start": self.monotonic_start,
            "monotonic_end": self.monotonic_end,
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "dropped_reasons": list(self.dropped_reasons),
            "coverage_scope": list(self.coverage_scope),
            "event_source": self.event_source,
            "heartbeat_count": self.heartbeat_count,
            "overflow_count": self.overflow_count,
        }


@dataclass(frozen=True)
class ObservedCompletion:
    body: dict[str, Any]
    request_commitment: str
    response_commitment: str
    scope: str
    complete: bool
    dropped_events: int
    counters: dict[str, Any]
    coverage: CoverageEnvelope | None = None

    def require_complete(self, expected_request: str) -> dict[str, Any]:
        if self.scope != "linux-request-v1" or self.complete is not True or type(self.dropped_events) is not int or self.dropped_events != 0:
            raise ObservationError("Observation coverage is incomplete")
        if self.request_commitment != expected_request or self.response_commitment != response_commitment(self.body):
            raise ObservationError("Observation request/response binding mismatch")
        coverage = self.coverage
        if coverage is None or coverage.observer_version != "observer-envelope-v1":
            raise ObservationError("Missing observation coverage envelope")
        if not coverage.request_id or type(coverage.request_id) is not str:
            raise ObservationError("Invalid observation request id")
        if not coverage.tracee_pid_set or any(type(pid) is not int or pid <= 0 for pid in coverage.tracee_pid_set):
            raise ObservationError("Invalid observed process set")
        if any(type(value) not in (int, float) or type(value) is bool or not math.isfinite(value) for value in (coverage.monotonic_start, coverage.monotonic_end)) or coverage.monotonic_end < coverage.monotonic_start:
            raise ObservationError("Invalid observation time boundary")
        if type(coverage.sequence_start) is not int or type(coverage.sequence_end) is not int or coverage.sequence_start < 0 or coverage.sequence_end < coverage.sequence_start:
            raise ObservationError("Invalid observation event sequence")
        if coverage.dropped_reasons or coverage.coverage_scope != ("linux-request-v1",):
            raise ObservationError("Observation coverage scope is incomplete")
        if not coverage.event_source or coverage.event_source == "unspecified":
            raise ObservationError("Missing observation event source")
        if type(coverage.heartbeat_count) is not int or coverage.heartbeat_count < 1:
            raise ObservationError("Missing observation heartbeat")
        if type(coverage.overflow_count) is not int or coverage.overflow_count != 0:
            raise ObservationError("Observation event buffer overflow")
        counter_fields = ("persistent_disk_writes", "network_egress_total", "network_egress_allowed", "network_egress_violations")
        flag_fields = ("request_body_logged", "response_body_logged")
        if set(self.counters) != set(counter_fields + flag_fields):
            raise ObservationError("Missing observation counters")
        if any(type(self.counters[field]) is not int or not 0 <= self.counters[field] < 2**64 for field in counter_fields):
            raise ObservationError("Invalid observation counters")
        if any(type(self.counters[field]) is not bool for field in flag_fields):
            raise ObservationError("Invalid observation flags")
        return dict(self.counters)


class AuditProvider(Protocol):
    async def observe(self, completion: Callable[[], Awaitable[dict[str, Any]]], request_digest: str) -> ObservedCompletion:
        ...
