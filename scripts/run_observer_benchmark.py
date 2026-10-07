from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import statistics
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from audit_harness.rpc_provider import UnixCollectorProvider


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, int((len(ordered) - 1) * fraction))
    return ordered[index]


def call(url: str) -> tuple[float, dict[str, Any]]:
    started = time.perf_counter_ns()
    with urllib.request.urlopen(url, timeout=30) as response:
        body = json.loads(response.read().decode("utf-8"))
    return (time.perf_counter_ns() - started) / 1_000_000, body


def process_cpu_seconds(pid: int) -> float:
    value = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    fields = value.rsplit(") ", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    return ticks / os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def summarize(values: list[float]) -> dict[str, float]:
    return {"p50_ms": percentile(values, 0.50), "p95_ms": percentile(values, 0.95), "p99_ms": percentile(values, 0.99), "mean_ms": statistics.fmean(values)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure controlled observer overhead without retaining response bodies")
    parser.add_argument("--url", default="http://127.0.0.1:18080/safe", help="collector-enabled worker endpoint")
    parser.add_argument("--baseline-url", default="http://127.0.0.1:18081/safe", help="identical worker endpoint with collector disabled")
    parser.add_argument("--collector-pid", type=int)
    parser.add_argument("--warmup", type=int, default=30)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report: dict[str, Any] = {"status": "BLOCKED", "collector_overhead": "not_measured", "url": args.url, "baseline_url": args.baseline_url}
    if os.name != "posix":
        report["reason"] = "benchmark requires the Linux controlled worker environment"
    elif args.warmup <= 0 or args.requests <= 0:
        report["reason"] = "warmup and requests must be positive"
    elif args.collector_pid is None:
        report["reason"] = "--collector-pid is required to measure collector CPU overhead"
    else:
        for _ in range(args.warmup):
            call(args.baseline_url)
        baseline = [call(args.baseline_url)[0] for _ in range(args.requests)]
        report["baseline"] = summarize(baseline)
        socket_path = os.environ.get("ZRO_COLLECTOR_SOCKET", "")
        if not socket_path:
            report["reason"] = "ZRO_COLLECTOR_SOCKET is required for the collector-enabled cohort"
        else:
            async def enabled_requests() -> tuple[list[float], list[dict[str, Any]]]:
                provider = UnixCollectorProvider(socket_path, timeout_seconds=30)
                durations: list[float] = []
                observations: list[dict[str, Any]] = []
                request_digest = "sha256:" + hashlib.sha256(b"zro-observer-benchmark").hexdigest()
                for _ in range(args.requests):
                    started = time.perf_counter_ns()
                    observed = await provider.observe(lambda: _async_call(args.url), request_digest)
                    durations.append((time.perf_counter_ns() - started) / 1_000_000)
                    observations.append(observed.counters)
                return durations, observations

            collector_cpu_start = process_cpu_seconds(args.collector_pid)
            enabled, observations = asyncio.run(enabled_requests())
            collector_cpu_end = process_cpu_seconds(args.collector_pid)
            report["collector_enabled"] = summarize(enabled)
            p99_delta = ((report["collector_enabled"]["p99_ms"] / report["baseline"]["p99_ms"]) - 1) * 100
            report["p99_delta_percent"] = p99_delta
            report["collector_cpu_seconds"] = max(0.0, collector_cpu_end - collector_cpu_start)
            report["collector_cpu_overhead_percent"] = report["collector_cpu_seconds"] / (sum(enabled) / 1000) * 100
            report["ring_buffer_overflow"] = sum(item.get("ring_buffer_overflow", 0) for item in observations)
            cpu_ok = report["collector_cpu_overhead_percent"] <= 5
            report["status"] = "PASS" if p99_delta <= 10 and cpu_ok and report["ring_buffer_overflow"] == 0 else "FAIL"
            if report["status"] == "FAIL":
                report["reason"] = "performance gate failed"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["status"] == "PASS" else 2


async def _async_call(url: str) -> dict[str, Any]:
    _, body = await asyncio.to_thread(call, url)
    return body


if __name__ == "__main__":
    raise SystemExit(main())
