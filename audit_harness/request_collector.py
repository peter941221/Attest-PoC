from __future__ import annotations

import time
from dataclasses import dataclass

from audit_harness.provider import CoverageEnvelope


@dataclass(frozen=True)
class CollectorEvent:
    request_id: str
    sequence: int
    pid: int
    kind: str
    monotonic_time: float
    parent_pid: int | None = None


class RequestCollector:
    """Bounded request-scoped event collector independent of the event source."""

    def __init__(self, request_id: str, root_pid: int, *, capacity: int = 4096, heartbeat_timeout: float = 5.0, event_source: str = "test-event-source", observer_version: str = "observer-envelope-v1", request_digest: str = "", collector_version: str = "test", kernel_release: str = "test", btf_fingerprint: str = "test", collector_binary_digest: str = "sha256:" + "0" * 64, worker_start_time: int = 0, worker_generation: str = "synthetic-worker-v1") -> None:
        if not request_id or root_pid <= 0 or capacity <= 0 or heartbeat_timeout <= 0:
            raise ValueError("invalid collector configuration")
        self.request_id = request_id
        self.root_pid = root_pid
        self.capacity = capacity
        self.heartbeat_timeout = heartbeat_timeout
        self.event_source = event_source
        self.observer_version = observer_version
        self.request_digest = request_digest
        self.collector_version = collector_version
        self.kernel_release = kernel_release
        self.btf_fingerprint = btf_fingerprint
        self.collector_binary_digest = collector_binary_digest
        self.worker_start_time = worker_start_time
        self.worker_generation = worker_generation
        self._started_at: float | None = None
        self._ended_at: float | None = None
        self._last_heartbeat: float | None = None
        self._next_sequence = 0
        self._events = 0
        self._pids = {root_pid}
        self._dropped_reasons: set[str] = set()
        self._overflow_count = 0
        self._finalized = False
        self._heartbeat_count = 0
        self._event_counts: dict[str, int] = {}

    def start(self, monotonic_time: float | None = None) -> None:
        if self._started_at is not None:
            self._dropped_reasons.add("duplicate_start")
            return
        timestamp = time.monotonic() if monotonic_time is None else monotonic_time
        self._started_at = timestamp
        self._last_heartbeat = timestamp

    def heartbeat(self, monotonic_time: float | None = None) -> None:
        timestamp = time.monotonic() if monotonic_time is None else monotonic_time
        if self._started_at is None or self._finalized:
            self._dropped_reasons.add("heartbeat_outside_request")
            return
        if self._last_heartbeat is not None and timestamp < self._last_heartbeat:
            self._dropped_reasons.add("clock_regression")
        self._last_heartbeat = timestamp
        self._heartbeat_count += 1

    def add_child(self, parent_pid: int, child_pid: int, monotonic_time: float | None = None) -> None:
        if parent_pid not in self._pids or child_pid <= 0:
            self._dropped_reasons.add("unowned_process")
            return
        self._pids.add(child_pid)
        self.ingest(CollectorEvent(self.request_id, self._next_sequence, child_pid, "process_start", time.monotonic() if monotonic_time is None else monotonic_time, parent_pid))

    def add_reader_failure(self, reason: str) -> None:
        if reason:
            self._dropped_reasons.add(reason)

    def ingest(self, event: CollectorEvent) -> None:
        if self._started_at is None or self._finalized:
            self._dropped_reasons.add("event_outside_request")
            return
        if event.request_id != self.request_id:
            self._dropped_reasons.add("request_mismatch")
            return
        if event.sequence != self._next_sequence:
            self._dropped_reasons.add("sequence_gap_or_replay")
            return
        if event.pid not in self._pids:
            self._dropped_reasons.add("unowned_process")
            return
        if self._events >= self.capacity:
            self._overflow_count += 1
            self._dropped_reasons.add("buffer_overflow")
            return
        if self._last_heartbeat is not None and event.monotonic_time < self._last_heartbeat:
            self._dropped_reasons.add("clock_regression")
        self._next_sequence += 1
        self._events += 1
        self._event_counts[event.kind] = self._event_counts.get(event.kind, 0) + 1

    def finalize(self, monotonic_time: float | None = None, response_digest: str = "") -> CoverageEnvelope:
        if self._finalized:
            self._dropped_reasons.add("duplicate_end")
        timestamp = time.monotonic() if monotonic_time is None else monotonic_time
        if self._started_at is None:
            self._dropped_reasons.add("missing_start")
            start = timestamp
        else:
            start = self._started_at
        if self._last_heartbeat is None or timestamp - self._last_heartbeat > self.heartbeat_timeout:
            self._dropped_reasons.add("heartbeat_timeout")
        self._ended_at = timestamp
        self._finalized = True
        return CoverageEnvelope(
            observer_version=self.observer_version,
            request_id=self.request_id,
            tracee_pid_set=tuple(sorted(self._pids)),
            monotonic_start=start,
            monotonic_end=timestamp,
            sequence_start=0,
            sequence_end=self._next_sequence,
            dropped_reasons=tuple(sorted(self._dropped_reasons)),
            coverage_scope=("linux-request-v1",),
            event_source=self.event_source,
            heartbeat_count=self._heartbeat_count,
            overflow_count=self._overflow_count,
            collector_version=self.collector_version,
            kernel_release=self.kernel_release,
            btf_fingerprint=self.btf_fingerprint,
            request_digest=self.request_digest,
            response_digest=response_digest,
            event_counts=tuple(sorted(self._event_counts.items())),
            collector_binary_digest=self.collector_binary_digest,
            dropped_events=0,
            sequence_gap_count=sum(1 for reason in self._dropped_reasons if reason == "sequence_gap_or_replay"),
            worker_pid=self.root_pid,
            worker_start_time=self.worker_start_time,
            worker_generation=self.worker_generation,
        )
