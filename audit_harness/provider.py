from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Awaitable, Callable, Protocol

from zro_attest.canonical import response_commitment
from zro_attest.audit_v5 import validate_digest
from zro_attest.network_isolation import validate_network_isolation
from zro_attest.netlink_guard import validate_netlink_guard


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
    collector_version: str = "unknown"
    kernel_release: str = "unknown"
    btf_fingerprint: str = ""
    request_digest: str = ""
    response_digest: str = ""
    event_counts: tuple[tuple[str, int], ...] = ()
    collector_binary_digest: str = ""
    dropped_events: int = 0
    sequence_gap_count: int = 0
    worker_pid: int = 0
    worker_start_time: int = 0
    worker_generation: str = ""
    boundary_barrier_version: str = ""
    boundary_inflight: int = -1
    boundary_drain_complete: bool = False
    baseline_sequence_end: int = 0
    baseline_event_counts: tuple[tuple[str, int], ...] = ()
    syscall_abi_version: str = ""
    pending_mutations_at_end: int = -1
    network_isolation: dict[str, Any] | None = None
    netlink_guard: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, object]:
        value = {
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
            "collector_version": self.collector_version,
            "kernel_release": self.kernel_release,
            "btf_fingerprint": self.btf_fingerprint,
            "request_digest": self.request_digest,
            "response_digest": self.response_digest,
            "event_counts": {key: value for key, value in self.event_counts},
            "collector_binary_digest": self.collector_binary_digest,
            "dropped_events": self.dropped_events,
            "sequence_gap_count": self.sequence_gap_count,
            "worker_pid": self.worker_pid,
            "worker_start_time": self.worker_start_time,
            "worker_generation": self.worker_generation,
            "boundary_barrier_version": self.boundary_barrier_version,
            "boundary_inflight": self.boundary_inflight,
            "boundary_drain_complete": self.boundary_drain_complete,
            "baseline_sequence_end": self.baseline_sequence_end,
            "baseline_event_counts": dict(self.baseline_event_counts),
            "syscall_abi_version": self.syscall_abi_version,
            "pending_mutations_at_end": self.pending_mutations_at_end,
        }
        if self.network_isolation is not None:
            value["network_isolation"] = self.network_isolation
        if self.netlink_guard is not None:
            value["netlink_guard"] = self.netlink_guard
        return value

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "CoverageEnvelope":
        if not isinstance(value, dict):
            raise ObservationError("Invalid coverage envelope")
        baseline_counts = value.get("baseline_event_counts", {})
        if not isinstance(baseline_counts, dict) or any(type(key) is not str or type(count) is not int or count < 0 for key, count in baseline_counts.items()):
            raise ObservationError("Invalid baseline event counts")
        event_counts = value.get("event_counts", {})
        if not isinstance(event_counts, dict):
            raise ObservationError("Invalid event counts")
        if any(type(key) is not str or type(count) is not int or count < 0 for key, count in event_counts.items()):
            raise ObservationError("Invalid event counts")
        return cls(
            observer_version=value["observer_version"],
            request_id=value["request_id"],
            tracee_pid_set=tuple(value["tracee_pid_set"]),
            monotonic_start=value["monotonic_start"],
            monotonic_end=value["monotonic_end"],
            sequence_start=value["sequence_start"],
            sequence_end=value["sequence_end"],
            dropped_reasons=tuple(value["dropped_reasons"]),
            coverage_scope=tuple(value["coverage_scope"]),
            event_source=value.get("event_source", "unspecified"),
            heartbeat_count=value.get("heartbeat_count", 0),
            overflow_count=value.get("overflow_count", 0),
            collector_version=value.get("collector_version", "unknown"),
            kernel_release=value.get("kernel_release", "unknown"),
            btf_fingerprint=value.get("btf_fingerprint", ""),
            request_digest=value.get("request_digest", ""),
            response_digest=value.get("response_digest", ""),
            event_counts=tuple(sorted(event_counts.items())),
            collector_binary_digest=value.get("collector_binary_digest", ""),
            dropped_events=value.get("dropped_events", 0),
            sequence_gap_count=value.get("sequence_gap_count", 0),
            worker_pid=value.get("worker_pid", 0),
            worker_start_time=value.get("worker_start_time", 0),
            worker_generation=value.get("worker_generation", ""),
            boundary_barrier_version=value.get("boundary_barrier_version", ""),
            boundary_inflight=value.get("boundary_inflight", -1),
            boundary_drain_complete=value.get("boundary_drain_complete", False),
            baseline_sequence_end=value.get("baseline_sequence_end", 0),
            baseline_event_counts=tuple(sorted(baseline_counts.items())),
            syscall_abi_version=value.get("syscall_abi_version", ""),
            pending_mutations_at_end=value.get("pending_mutations_at_end", -1),
            network_isolation=value.get("network_isolation"),
            netlink_guard=value.get("netlink_guard"),
        )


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

    def require_complete(self, expected_request: str, *, expected_collector_digest: str | None = None, expected_netlink_guard_digest: str | None = None) -> dict[str, Any]:
        if self.scope != "linux-request-v1" or self.complete is not True or type(self.dropped_events) is not int or self.dropped_events != 0:
            raise ObservationError("Observation coverage is incomplete")
        if self.request_commitment != expected_request or self.response_commitment != response_commitment(self.body):
            raise ObservationError("Observation request/response binding mismatch")
        coverage = self.coverage
        if coverage is None or coverage.observer_version != "observer-envelope-v2":
            raise ObservationError("Missing observation coverage envelope")
        if not coverage.request_id or type(coverage.request_id) is not str:
            raise ObservationError("Invalid observation request id")
        if not coverage.tracee_pid_set or any(type(pid) is not int or pid <= 0 for pid in coverage.tracee_pid_set):
            raise ObservationError("Invalid observed process set")
        if len(set(coverage.tracee_pid_set)) != len(coverage.tracee_pid_set):
            raise ObservationError("Invalid observed process set")
        if any(type(value) not in (int, float) or type(value) is bool or not math.isfinite(value) for value in (coverage.monotonic_start, coverage.monotonic_end)) or coverage.monotonic_end <= coverage.monotonic_start:
            raise ObservationError("Invalid observation time boundary")
        if type(coverage.sequence_start) is not int or type(coverage.sequence_end) is not int or coverage.sequence_start < 0 or coverage.sequence_end < coverage.sequence_start:
            raise ObservationError("Invalid observation event sequence")
        if type(coverage.dropped_events) is not int or coverage.dropped_events != 0:
            raise ObservationError("Observation event loss detected")
        if type(coverage.sequence_gap_count) is not int or coverage.sequence_gap_count != 0:
            raise ObservationError("Observation event sequence gap detected")
        if coverage.dropped_reasons or coverage.coverage_scope != ("linux-request-v1",):
            raise ObservationError("Observation coverage scope is incomplete")
        if not coverage.event_source or coverage.event_source == "unspecified":
            raise ObservationError("Missing observation event source")
        if type(coverage.heartbeat_count) is not int or coverage.heartbeat_count < 1:
            raise ObservationError("Missing observation heartbeat")
        if type(coverage.overflow_count) is not int or coverage.overflow_count != 0:
            raise ObservationError("Observation event buffer overflow")
        if coverage.observer_version == "observer-envelope-v2":
            identities = (coverage.collector_version, coverage.kernel_release, coverage.btf_fingerprint, coverage.worker_generation, coverage.collector_binary_digest)
            if any(type(identity) is not str or not identity for identity in identities):
                raise ObservationError("Invalid production observer identity")
            if coverage.boundary_barrier_version != "kernel-inflight-v2" or type(coverage.boundary_inflight) is not int or coverage.boundary_inflight != 0 or coverage.boundary_drain_complete is not True:
                raise ObservationError("Incomplete kernel request boundary")
            if coverage.syscall_abi_version not in {"linux-syscall-v3", "linux-syscall-v4"} or type(coverage.pending_mutations_at_end) is not int or coverage.pending_mutations_at_end != 0:
                raise ObservationError("Incomplete syscall return coverage")
            try:
                validate_network_isolation(coverage.network_isolation)
            except ValueError as error:
                raise ObservationError("Incomplete private network isolation") from error
            if coverage.syscall_abi_version == "linux-syscall-v4":
                try:
                    validate_netlink_guard(coverage.netlink_guard, coverage.network_isolation["namespace_inode"], expected_netlink_guard_digest)
                except ValueError as error:
                    raise ObservationError("Incomplete or untrusted netlink query guard") from error
            elif coverage.netlink_guard is not None or expected_netlink_guard_digest is not None:
                raise ObservationError("Netlink guard requires syscall v4; downgrade rejected")
            if type(coverage.baseline_sequence_end) is not int or coverage.baseline_sequence_end < 0 or any(type(key) is not str or type(count) is not int or count < 0 for key, count in coverage.baseline_event_counts):
                raise ObservationError("Invalid baseline event coverage")
            if coverage.event_source != "ebpf-co-re" or not coverage.collector_version or not coverage.kernel_release or not coverage.btf_fingerprint:
                raise ObservationError("Incomplete production observer identity")
            if type(coverage.worker_pid) is not int or coverage.worker_pid <= 0 or coverage.worker_pid not in coverage.tracee_pid_set or type(coverage.worker_start_time) is not int or coverage.worker_start_time <= 0 or not coverage.worker_generation:
                raise ObservationError("Incomplete worker identity")
            if coverage.request_digest != expected_request or coverage.response_digest != response_commitment(self.body):
                raise ObservationError("Coverage envelope binding mismatch")
            if not coverage.collector_binary_digest.startswith("sha256:"):
                raise ObservationError("Missing collector binary digest")
            if not expected_collector_digest or coverage.collector_binary_digest != expected_collector_digest:
                raise ObservationError("Collector binary digest is not trusted")
            try:
                validate_digest(coverage.collector_binary_digest)
                if expected_collector_digest is not None:
                    validate_digest(expected_collector_digest)
            except ValueError as error:
                raise ObservationError("Invalid collector binary digest") from error
            if any(type(key) is not str or type(value) is not int or value < 0 for key, value in coverage.event_counts):
                raise ObservationError("Invalid event counts")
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
