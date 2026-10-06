from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Protocol

from zro_attest.canonical import response_commitment


class ObservationError(RuntimeError):
    pass


@dataclass(frozen=True)
class ObservedCompletion:
    body: dict[str, Any]
    request_commitment: str
    response_commitment: str
    scope: str
    complete: bool
    dropped_events: int
    counters: dict[str, Any]

    def require_complete(self, expected_request: str) -> dict[str, Any]:
        if self.scope != "linux-request-v1" or self.complete is not True or type(self.dropped_events) is not int or self.dropped_events != 0:
            raise ObservationError("Observation coverage is incomplete")
        if self.request_commitment != expected_request or self.response_commitment != response_commitment(self.body):
            raise ObservationError("Observation request/response binding mismatch")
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
