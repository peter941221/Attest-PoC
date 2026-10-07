from __future__ import annotations

import argparse
import asyncio
import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc import read_frame, write_frame
from audit_harness.rpc_provider import UnixCollectorProvider
from zro_attest.canonical import response_commitment

CASE_EXPECTATIONS = {"safe": "PASS", "fork": "PASS", "thread": "PASS", "partialipc": "PASS", "loopback": "PASS", "loopback-v6": "PASS", "disk": "POLICY_REJECTED", "writev": "POLICY_REJECTED", "pwrite": "POLICY_REJECTED", "rename": "POLICY_REJECTED", "unlink": "POLICY_REJECTED", "failedwrite": "POLICY_REJECTED", "egress": "POLICY_REJECTED", "lan-egress": "POLICY_REJECTED", "logging": "POLICY_REJECTED", "slow-recovered": "OBSERVATION_UNKNOWN", "overflow": "OBSERVATION_UNKNOWN", "slow": "OBSERVATION_UNKNOWN"}


async def exchange(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, value: dict[str, Any]) -> dict[str, Any]:
    await asyncio.wait_for(write_frame(writer, value), timeout=10)
    return await asyncio.wait_for(read_frame(reader), timeout=10)


async def rpc(socket_path: str, value: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(socket_path)
    try:
        return await exchange(reader, writer, value)
    finally:
        writer.close()
        await writer.wait_closed()


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 15) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def http_json(case: str, worker_socket: str | None = None) -> dict[str, Any]:
    connection = UnixHTTPConnection(worker_socket) if worker_socket else http.client.HTTPConnection("127.0.0.1", 18080, timeout=15)
    try:
        connection.request("GET", "/" + case)
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError("controlled worker rejected matrix request")
        payload = response.read(65537)
        if len(payload) > 65536:
            raise RuntimeError("controlled worker response exceeds metadata fixture bound")
        return json.loads(payload)
    finally:
        connection.close()


def wait_for_socket(socket_path: Path, process: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if socket_path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError("collector exited before its socket appeared")
        time.sleep(0.1)
    raise TimeoutError("collector Unix socket did not appear")


def stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


def validate_case(coverage_value: dict[str, Any], body: dict[str, Any], request_digest: str, collector_digest: str) -> tuple[str, dict[str, Any]]:
    coverage = CoverageEnvelope.from_dict(coverage_value)
    counters = UnixCollectorProvider._counters(coverage)
    observed = ObservedCompletion(body, request_digest, response_commitment(body), "linux-request-v1", True, coverage.dropped_events, counters, coverage)
    try:
        observed.require_complete(request_digest, expected_collector_digest=collector_digest)
    except ObservationError:
        return "OBSERVATION_UNKNOWN", {"event_counts": dict(coverage.event_counts), "dropped_reasons": list(coverage.dropped_reasons), "dropped_events": coverage.dropped_events, "sequence_gap_count": coverage.sequence_gap_count}
    counts = dict(coverage.event_counts)
    policy_event = counters["persistent_disk_writes"] > 0 or counters["network_egress_violations"] > 0 or counters["request_body_logged"] or counters["response_body_logged"]
    metadata = {"event_counts": counts, "dropped_reasons": [], "dropped_events": 0, "sequence_gap_count": 0, "sequence_start": coverage.sequence_start, "sequence_end": coverage.sequence_end, "worker_pid": coverage.worker_pid, "worker_generation": coverage.worker_generation, "tracee_pid_set": list(coverage.tracee_pid_set), "observer_version": coverage.observer_version, "event_source": coverage.event_source, "heartbeat_count": coverage.heartbeat_count, "btf_fingerprint": coverage.btf_fingerprint}
    metadata.update(boundary_barrier_version=coverage.boundary_barrier_version, boundary_inflight=coverage.boundary_inflight, boundary_drain_complete=coverage.boundary_drain_complete, baseline_sequence_end=coverage.baseline_sequence_end, baseline_event_counts=dict(coverage.baseline_event_counts))
    metadata["network_isolation"] = coverage.network_isolation
    return "POLICY_REJECTED" if policy_event else "PASS", metadata


def read_worker_capabilities(worker_pid: int) -> dict[str, int]:
    capabilities: dict[str, int] = {}
    for line in Path(f"/proc/{worker_pid}/status").read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition(":")
        if separator and name in {"CapEff", "CapPrm", "CapInh", "CapAmb"}:
            capabilities[name] = int(value.strip(), 16)
    return capabilities


async def run_case(socket_path: str, case: str, collector_digest: str, worker_socket: str | None = None) -> dict[str, Any]:
    request_id = "linux-matrix-" + case
    request_digest = "sha256:" + hashlib.sha256(case.encode()).hexdigest()
    reader, writer = await asyncio.open_unix_connection(socket_path)
    try:
        begin_message = {"operation": "begin", "request_id": request_id, "request_digest": request_digest, "scope": "linux-request-v1"}
        if worker_socket is not None:
            begin_message["worker_socket"] = worker_socket
        begin = await exchange(reader, writer, begin_message)
        if begin.get("ok") is not True:
            return {"case": case, "status": "OBSERVATION_UNKNOWN", "error_code": begin.get("error_code")}
        await exchange(reader, writer, {"operation": "heartbeat", "request_id": request_id})
        body = await asyncio.to_thread(http_json, case, worker_socket)
        if case == "slow-recovered":
            await exchange(reader, writer, {"operation": "heartbeat", "request_id": request_id})
        end = await exchange(reader, writer, {"operation": "end", "request_id": request_id, "response_digest": response_commitment(body)})
        if end.get("ok") is not True:
            return {"case": case, "status": "OBSERVATION_UNKNOWN", "error_code": end.get("error_code")}
        status, metadata = validate_case(end["coverage"], body, request_digest, collector_digest)
        capabilities = read_worker_capabilities(begin["worker_pid"])
        has_no_capabilities = set(capabilities) == {"CapEff", "CapPrm", "CapInh", "CapAmb"} and all(value == 0 for value in capabilities.values())
        if capabilities != body.get("capabilities"):
            has_no_capabilities = False
        if not has_no_capabilities:
            status = "FAIL_WORKER_PRIVILEGE_ISOLATION"
        counts = metadata["event_counts"]
        if case in {"egress", "lan-egress"} and (counts.get("external_connect", 0) == 0 or body.get("external_connect_errno") != 101):
            status = "FAIL_EXTERNAL_NETWORK_ISOLATION"
        if case in {"loopback", "loopback-v6"} and (body.get("loopback_round_trip") is not True or counts.get("successful_network_send_bytes", 0) < len(b"metadata-probe") or counts.get("external_connect", 0) != 0):
            status = "FAIL_PRIVATE_LOOPBACK_COVERAGE"
        if case == "fork" and not (counts.get("process_fork", 0) > 0 and counts.get("process_exec", 0) > 0):
            status = "FAIL_FORK_COVERAGE"
        if case == "thread" and counts.get("file_open", 0) == 0:
            status = "FAIL_THREAD_COVERAGE"
        if case == "disk" and counts.get("file_open_write_intent", 0) == 0:
            status = "FAIL_WRITE_INTENT_COVERAGE"
        if case in {"disk", "writev", "pwrite", "rename", "unlink"} and counts.get("successful_write_bytes", 0) != (len(b"observer-matrix") if case == "disk" else 6):
            status = "FAIL_SUCCESSFUL_WRITE_ACCOUNTING"
        if case == "failedwrite" and (counts.get("syscall_failures", 0) < 1 or counts.get("successful_write_bytes", 0) != 0 or body.get("write_failed") is not True):
            status = "FAIL_FAILED_WRITE_ACCOUNTING"
        if case == "partialipc" and (body.get("partial_return") is not True or counts.get("successful_ipc_write_bytes", 0) < body.get("partial_bytes", 0)):
            status = "FAIL_PARTIAL_RETURN_ACCOUNTING"
        if case in {"rename", "unlink"} and counts.get("file_" + case, 0) < 1:
            status = "FAIL_MUTATION_FAMILY_COVERAGE"
        return {"case": case, "status": status, "expected_status": CASE_EXPECTATIONS[case], "worker_capabilities_zero": has_no_capabilities, **metadata}
    finally:
        writer.close()
        await writer.wait_closed()


async def run_matrix(socket_path: str, worker_socket: str | None) -> dict[str, Any]:
    status = await rpc(socket_path, {"operation": "status"})
    report: dict[str, Any] = {"status": "BLOCKED", "event_source": "ebpf-co-re", "acceptance_level": "native-observer-component", "full_production_matrix_complete": False, "cases": [], "status_response": status, "coverage_semantics": "x86_64 syscall entry/return metadata and descriptor classification; bounded userspace queue overflow (not forced BPF-ring saturation); external-address attempt is deliberately unsuccessful; stderr write is not content inspection"}
    collector_status = status.get("status", {})
    if collector_status.get("production_usable") is not True:
        report["reason"] = "collector is not production usable on this host"
        return report
    collector_digest = collector_status.get("collector_binary_digest", "")
    if not collector_digest:
        report["reason"] = "collector status is missing its loaded binary digest"
        return report
    if worker_socket is not None:
        rejection = await rpc(socket_path, {"operation": "begin", "request_id": "unowned-worker", "request_digest": "sha256:" + "0" * 64, "scope": "linux-request-v1", "worker_socket": worker_socket + ".unowned"})
        report["unowned_worker_socket_rejected"] = rejection.get("ok") is False and rejection.get("error_code") == "OBSERVER_REJECTED"
        if not report["unowned_worker_socket_rejected"]:
            report.update(status="FAIL", reason="collector accepted an unowned worker endpoint")
            return report
    if worker_socket is not None:
        repeated = [await run_case(socket_path, "safe", collector_digest, worker_socket) for _ in range(20)]
        report["boundary_repetition"] = {"requests": len(repeated), "passed": sum(result["status"] == "PASS" for result in repeated), "status": "PASS" if all(result["status"] == "PASS" for result in repeated) else "FAIL"}
    for case in CASE_EXPECTATIONS:
        result = await run_case(socket_path, case, collector_digest, worker_socket)
        report["cases"].append(result)
    if worker_socket is not None:
        await asyncio.to_thread(http_json, "disk", worker_socket)
        next_request = await run_case(socket_path, "safe", collector_digest, worker_socket)
        poisoned_status = await rpc(socket_path, {"operation": "status"})
        reasons = poisoned_status.get("status", {}).get("observer_errors", [])
        report["background_write_guard"] = {
            "status": "PASS" if validate_background_guard(next_request["status"], reasons, poisoned_status.get("status", {}).get("production_usable")) else "FAIL",
            "next_request_status": next_request["status"], "observer_errors": reasons,
            "production_usable_after_background_write": poisoned_status.get("status", {}).get("production_usable"),
        }
    components_pass = all(result["status"] == CASE_EXPECTATIONS[result["case"]] for result in report["cases"])
    guards_pass = all(report.get(guard, {}).get("status", "PASS") == "PASS" for guard in ("boundary_repetition", "background_write_guard"))
    report["status"] = "PASS" if components_pass and guards_pass else "FAIL"
    return report


def validate_background_guard(next_request_status: str, reasons: list[str], production_usable: bool) -> bool:
    return next_request_status == "OBSERVATION_UNKNOWN" and bool({"background_activity", "boundary_activity"}.intersection(reasons)) and production_usable is False


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the real Linux eBPF observer component matrix")
    parser.add_argument("--collector", type=Path, default=ROOT / "observer_collector/target/release/zro-observer-collector")
    parser.add_argument("--bpf-object", type=Path, default=ROOT / "observer_collector/bpf/zro_observer.bpf.o")
    parser.add_argument("--socket", type=Path, help="existing independently privileged collector socket")
    parser.add_argument("--worker-socket", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report: dict[str, Any] = {"event_source": "ebpf-co-re", "cases": [], "status": "BLOCKED", "acceptance_level": "native-observer-component", "full_production_matrix_complete": False}
    try:
        if sys.platform != "linux":
            report["reason"] = "real eBPF acceptance requires Linux"
        elif args.socket:
            report = asyncio.run(run_matrix(str(args.socket), str(args.worker_socket) if args.worker_socket else None))
        elif not args.collector.is_file() or not args.bpf_object.is_file():
            report["reason"] = "release collector or BPF object is missing"
        else:
            with tempfile.TemporaryDirectory(prefix="zro-observer-matrix-") as directory:
                socket_path = Path(directory) / "collector.sock"
                environment = os.environ.copy()
                environment.update({"ZRO_BPF_OBJECT": str(args.bpf_object), "ZRO_WORKER_COMMAND": json.dumps([sys.executable, str(ROOT / "scripts/linux_observer_worker.py"), "--output", str(Path(directory) / "output.bin")]), "ZRO_GATEWAY_UID": str(os.getuid())})
                process = subprocess.Popen([str(args.collector), "--socket", str(socket_path)], env=environment, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    wait_for_socket(socket_path, process)
                    report = asyncio.run(run_matrix(str(socket_path), None))
                finally:
                    stop_process(process)
    except (OSError, RuntimeError, TimeoutError, ValueError, KeyError, asyncio.TimeoutError) as error:
        report.update({"status": "FAIL", "reason": type(error).__name__})
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
