from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from audit_harness.provider import ObservedCompletion, ObservationError
from audit_harness.rpc_provider import UnixCollectorProvider
from scripts.run_linux_observer_matrix import UnixHTTPConnection
from zro_attest.binding import RequestContext
from zro_attest.canonical import decode_json_object, response_commitment


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, int((len(ordered) - 1) * fraction))
    return ordered[index]


def call(url: str, worker_socket: str | None = None, payload: dict[str, Any] | None = None) -> tuple[float, dict[str, Any]]:
    started = time.perf_counter_ns()
    data = None if payload is None else json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if worker_socket:
        endpoint = urlsplit(url)
        connection = UnixHTTPConnection(worker_socket, timeout=30)
        try:
            connection.request("GET" if data is None else "POST", endpoint.path + ("?" + endpoint.query if endpoint.query else ""), body=data, headers={} if data is None else {"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError("benchmark worker request was rejected")
            body = decode_json_object(response.read(2 * 1024 * 1024 + 1))
        finally:
            connection.close()
    else:
        request = urllib.request.Request(url, data=data, headers={} if data is None else {"Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
            body = decode_json_object(response.read(32 * 1024 * 1024 + 1))
    return (time.perf_counter_ns() - started) / 1_000_000, body


def process_cpu_seconds(pid: int) -> float:
    value = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    fields = value.rsplit(") ", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    return ticks / os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def process_peak_memory_bytes(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) * 1024
    raise ValueError("collector peak memory is unavailable")


def summarize(values: list[float]) -> dict[str, float]:
    return {"p50_ms": percentile(values, 0.50), "p95_ms": percentile(values, 0.95), "p99_ms": percentile(values, 0.99), "mean_ms": statistics.fmean(values)}


def observation_metadata(observed: ObservedCompletion, request_digest: str, collector_digest: str) -> dict[str, int]:
    observed.require_complete(request_digest, expected_collector_digest=collector_digest)
    coverage = observed.coverage
    if coverage is None:
        raise ObservationError("benchmark is missing coverage")
    return {"ring_buffer_overflow": coverage.overflow_count, "dropped_events": coverage.dropped_events, "sequence_gap_count": coverage.sequence_gap_count}


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure controlled observer overhead without retaining response bodies")
    parser.add_argument("--url", default="http://127.0.0.1:18080/safe", help="collector-enabled worker endpoint")
    parser.add_argument("--baseline-url", default="http://127.0.0.1:18081/safe", help="identical worker endpoint with collector disabled")
    parser.add_argument("--collector-pid", type=int)
    parser.add_argument("--worker-socket")
    parser.add_argument("--baseline-worker-socket")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--request-file", type=Path, help="customer-owned JSON request reused identically for both POST cohorts; never copied into reports")
    inputs.add_argument("--request-set-file", type=Path, help="customer-owned JSON object with a nonempty requests array; same sequence for both cohorts")
    parser.add_argument("--warmup", type=int, default=30)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report: dict[str, Any] = {"status": "BLOCKED", "collector_overhead": "not_measured", "url": args.url, "baseline_url": args.baseline_url, "acceptance_level": "observer-overhead-measurement", "requests": args.requests, "warmup": args.warmup}
    if os.name != "posix":
        report["reason"] = "benchmark requires the Linux controlled worker environment"
    elif args.warmup <= 0 or args.requests <= 0:
        report["reason"] = "warmup and requests must be positive"
    elif args.collector_pid is None:
        report["reason"] = "--collector-pid is required to measure collector CPU overhead"
    else:
        try:
            payloads = [None]
            input_path = args.request_set_file or args.request_file
            if input_path:
                with input_path.open("rb") as stream:
                    supplied = decode_json_object(stream.read(2 * 1024 * 1024 + 1))
                payloads = supplied.get("requests") if args.request_set_file else [supplied]
                if not isinstance(payloads, list) or not payloads or any(not isinstance(payload, dict) or payload.get("stream") not in (None, False) for payload in payloads):
                    raise ValueError("benchmark requires nonempty non-streaming request objects")
            enabled_path = urlsplit(args.url)
            baseline_path = urlsplit(args.baseline_url)
            if (enabled_path.path, enabled_path.query) != (baseline_path.path, baseline_path.query):
                raise ValueError("baseline and enabled request paths must match")
            request_metadata = {"method": "GET" if payloads[0] is None else "POST", "path": enabled_path.path, "query": enabled_path.query, "requests": payloads}
            report.update(request_set_digest=response_commitment(request_metadata), distinct_input_count=len(payloads), same_request_set=True, same_proof_mode=True, proof_mode="none", queue_bounded=True, cpu_basis="percent of one logical CPU", peak_memory_basis="collector lifetime VmHWM")
            for index in range(args.warmup):
                call(args.baseline_url, args.baseline_worker_socket, payloads[index % len(payloads)])
            baseline = [call(args.baseline_url, args.baseline_worker_socket, payloads[(args.warmup + index) % len(payloads)])[0] for index in range(args.requests)]
            report["baseline"] = summarize(baseline)
            socket_path = os.environ.get("ZRO_COLLECTOR_SOCKET", "")
            collector_digest = os.environ.get("ZRO_TRUSTED_COLLECTOR_DIGEST", "")
            if not socket_path or not collector_digest:
                report["reason"] = "ZRO_COLLECTOR_SOCKET and ZRO_TRUSTED_COLLECTOR_DIGEST are required"
            else:
                async def enabled_requests() -> tuple[list[float], list[dict[str, Any]], float]:
                    provider = UnixCollectorProvider(socket_path, timeout_seconds=30, worker_socket=args.worker_socket)
                    durations: list[float] = []
                    observations: list[dict[str, Any]] = []
                    collector_cpu_start = 0.0
                    for index in range(args.warmup + args.requests):
                        if index == args.warmup:
                            collector_cpu_start = process_cpu_seconds(args.collector_pid)
                        payload = payloads[index % len(payloads)]
                        request_digest = RequestContext.create(payload if payload is not None else request_metadata).commitment
                        started = time.perf_counter_ns()
                        observed = await provider.observe(lambda: _async_call(args.url, args.worker_socket, payload), request_digest)
                        metadata = observation_metadata(observed, request_digest, collector_digest)
                        if index >= args.warmup:
                            durations.append((time.perf_counter_ns() - started) / 1_000_000)
                            observations.append(metadata)
                    return durations, observations, max(0.0, process_cpu_seconds(args.collector_pid) - collector_cpu_start)

                enabled, observations, collector_cpu_seconds = asyncio.run(enabled_requests())
                report["collector_enabled"] = summarize(enabled)
                p99_delta = ((report["collector_enabled"]["p99_ms"] / report["baseline"]["p99_ms"]) - 1) * 100
                for percentile_name in ("p50", "p95", "p99"):
                    report[percentile_name + "_delta_percent"] = ((report["collector_enabled"][percentile_name + "_ms"] / report["baseline"][percentile_name + "_ms"]) - 1) * 100
                report["collector_overhead"] = "measured"
                report["collector_peak_memory_bytes"] = process_peak_memory_bytes(args.collector_pid)
                report["collector_cpu_seconds"] = collector_cpu_seconds
                report["collector_cpu_overhead_percent"] = report["collector_cpu_seconds"] / (sum(enabled) / 1000) * 100
                for field in ("ring_buffer_overflow", "dropped_events", "sequence_gap_count"):
                    report[field] = sum(item[field] for item in observations)
                report["complete_envelopes"] = len(observations)
                cpu_ok = report["collector_cpu_overhead_percent"] <= 5
                report["status"] = "PASS" if p99_delta <= 10 and cpu_ok and all(report[field] == 0 for field in ("ring_buffer_overflow", "dropped_events", "sequence_gap_count")) else "FAIL"
                if report["status"] == "FAIL":
                    report["reason"] = "performance gate failed"
        except (OSError, ValueError, TypeError, KeyError, ObservationError, asyncio.TimeoutError) as error:
            report.update(status="FAIL", reason="observation or measurement failed", failure_type=type(error).__name__)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["status"] == "PASS" else 2


async def _async_call(url: str, worker_socket: str | None = None, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    _, body = await asyncio.to_thread(call, url, worker_socket, payload)
    return body


if __name__ == "__main__":
    raise SystemExit(main())
