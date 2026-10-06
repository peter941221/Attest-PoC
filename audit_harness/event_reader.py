from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable, Iterator

from audit_harness.request_collector import CollectorEvent, RequestCollector


class EventReaderError(ValueError):
    pass


@dataclass(frozen=True)
class ReaderStats:
    lines_read: int
    malformed_lines: int
    capacity_exceeded: bool


class JsonEventReader:
    """Bounded newline-delimited adapter for audit/eBPF bridge processes."""

    def __init__(self, lines: Iterable[bytes | str], *, max_line_bytes: int = 16 * 1024, max_events: int = 4096) -> None:
        if max_line_bytes <= 0 or max_events <= 0:
            raise ValueError("reader limits must be positive")
        self.lines = lines
        self.max_line_bytes = max_line_bytes
        self.max_events = max_events
        self.stats = ReaderStats(0, 0, False)

    def _decode(self, line: bytes | str) -> CollectorEvent:
        raw = line.encode("utf-8") if isinstance(line, str) else line
        if len(raw) > self.max_line_bytes:
            raise EventReaderError("event line exceeds capacity")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise EventReaderError("malformed event JSON") from error
        if not isinstance(value, dict):
            raise EventReaderError("event must be an object")
        required = {"request_id", "sequence", "pid", "kind", "monotonic_time"}
        if not required.issubset(value):
            raise EventReaderError("event is missing required fields")
        parent_pid = value.get("parent_pid")
        if parent_pid is not None and (type(parent_pid) is not int or parent_pid <= 0):
            raise EventReaderError("invalid parent pid")
        if type(value["request_id"]) is not str or not value["request_id"]:
            raise EventReaderError("invalid request id")
        if type(value["sequence"]) is not int or value["sequence"] < 0:
            raise EventReaderError("invalid sequence")
        if type(value["pid"]) is not int or value["pid"] <= 0:
            raise EventReaderError("invalid pid")
        if type(value["kind"]) is not str or not value["kind"]:
            raise EventReaderError("invalid event kind")
        if type(value["monotonic_time"]) not in (int, float) or type(value["monotonic_time"]) is bool:
            raise EventReaderError("invalid event time")
        return CollectorEvent(value["request_id"], value["sequence"], value["pid"], value["kind"], value["monotonic_time"], parent_pid)

    def __iter__(self) -> Iterator[CollectorEvent]:
        lines_read = 0
        malformed_lines = 0
        emitted = 0
        capacity_exceeded = False
        for line in self.lines:
            lines_read += 1
            if emitted >= self.max_events:
                capacity_exceeded = True
                break
            try:
                event = self._decode(line)
            except EventReaderError:
                malformed_lines += 1
                continue
            emitted += 1
            yield event
        self.stats = ReaderStats(lines_read, malformed_lines, capacity_exceeded)

    def ingest_into(self, collector: RequestCollector) -> ReaderStats:
        for event in self:
            collector.ingest(event)
        if self.stats.malformed_lines:
            collector.add_reader_failure("malformed_event")
        if self.stats.capacity_exceeded:
            collector.add_reader_failure("reader_capacity_exceeded")
        return self.stats
