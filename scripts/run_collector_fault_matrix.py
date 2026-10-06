from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit_harness.event_reader import JsonEventReader
from audit_harness.request_collector import CollectorEvent, RequestCollector


def _base() -> RequestCollector:
    collector = RequestCollector("request-id", 100, heartbeat_timeout=1.0)
    collector.start(1.0)
    collector.heartbeat(1.1)
    return collector


def main() -> int:
    cases: dict[str, tuple[RequestCollector, bool]] = {}

    safe = _base()
    safe.ingest(CollectorEvent("request-id", 0, 100, "request_start", 1.2))
    safe.heartbeat(1.3)
    cases["safe"] = (safe, True)

    disk = _base()
    disk.ingest(CollectorEvent("request-id", 0, 100, "file_write", 1.2))
    cases["disk"] = (disk, True)

    network = _base()
    network.ingest(CollectorEvent("request-id", 0, 100, "external_connect", 1.2))
    cases["network"] = (network, True)

    logging_case = _base()
    logging_case.ingest(CollectorEvent("request-id", 0, 100, "sensitive_log", 1.2))
    cases["logging"] = (logging_case, True)

    timeout = _base()
    timeout.ingest(CollectorEvent("request-id", 0, 100, "request_start", 1.2))
    cases["timeout"] = (timeout, False)

    collector_stop = _base()
    collector_stop.add_reader_failure("collector_stopped")
    cases["collector-stop"] = (collector_stop, False)

    replay = _base()
    JsonEventReader([
        '{"request_id":"request-id","sequence":0,"pid":100,"kind":"request_start","monotonic_time":1.2}',
        '{"request_id":"request-id","sequence":0,"pid":100,"kind":"replay","monotonic_time":1.3}',
    ]).ingest_into(replay)
    cases["replay"] = (replay, False)

    result = {}
    failed = False
    for name, (collector, should_be_clean) in cases.items():
        envelope = collector.finalize(1.5 if name != "timeout" else 3.0)
        clean = not envelope.dropped_reasons
        result[name] = {"clean": clean, "expected_clean": should_be_clean, "dropped_reasons": list(envelope.dropped_reasons), "tracee_pid_set": list(envelope.tracee_pid_set)}
        failed |= clean != should_be_clean
    print(json.dumps(result, sort_keys=True, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
