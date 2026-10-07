from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from audit_harness.rpc import read_frame, write_frame
from zro_attest.canonical import response_commitment


async def rpc(socket_path: str, value: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(socket_path)
    try:
        await write_frame(writer, value)
        return await read_frame(reader)
    finally:
        writer.close()
        await writer.wait_closed()


def http_json(path: str) -> dict[str, Any]:
    with urllib.request.urlopen(f"http://127.0.0.1:18080/{path}", timeout=2) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_for_socket(socket_path: Path, process: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if socket_path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError(f"collector exited with status {process.returncode}")
        time.sleep(0.1)
    raise TimeoutError("collector Unix socket did not appear")


def stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix":
        os.killpg(process.pid, signal.SIGTERM)
    else:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()


async def run_case(socket_path: str, case: str) -> dict[str, Any]:
    request_id = f"linux-matrix-{case}"
    request_digest = "sha256:" + hashlib.sha256(case.encode("utf-8")).hexdigest()
    begin = await rpc(socket_path, {"operation": "begin", "request_id": request_id, "request_digest": request_digest, "scope": "linux-request-v1"})
    if begin.get("ok") is not True:
        return {"case": case, "status": "OBSERVATION_UNKNOWN", "error": begin}
    await rpc(socket_path, {"operation": "heartbeat"})
    body = http_json(case)
    response_digest = response_commitment(body)
    end = await rpc(socket_path, {"operation": "end", "response_digest": response_digest})
    if end.get("ok") is not True:
        return {"case": case, "status": "OBSERVATION_UNKNOWN", "error": end}
    coverage = end.get("coverage", {})
    reasons = coverage.get("dropped_reasons", [])
    counts = coverage.get("event_counts", {})
    complete = not reasons and coverage.get("dropped_events", 0) == 0 and coverage.get("sequence_gap_count", 0) == 0
    policy_event = any(counts.get(name, 0) > 0 for name in ("file_write", "file_open_write_intent", "external_connect"))
    return {
        "case": case,
        "status": "POLICY_REJECTED" if complete and policy_event else "PASS" if complete else "OBSERVATION_UNKNOWN",
        "sequence_start": coverage.get("sequence_start"),
        "sequence_end": coverage.get("sequence_end"),
        "sequence_gap_count": coverage.get("sequence_gap_count"),
        "dropped_events": coverage.get("dropped_events"),
        "dropped_reasons": reasons,
        "event_counts": counts,
        "worker_pid": coverage.get("worker_pid"),
        "worker_generation": coverage.get("worker_generation"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the real Linux eBPF observer acceptance matrix")
    parser.add_argument("--collector", type=Path, default=ROOT / "observer_collector" / "target" / "release" / "zro-observer-collector")
    parser.add_argument("--bpf-object", type=Path, default=ROOT / "observer_collector" / "bpf" / "zro_observer.bpf.o")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report: dict[str, Any] = {"event_source": "ebpf-co-re", "cases": [], "status": "BLOCKED"}
    if os.name != "posix":
        report["reason"] = "real eBPF acceptance requires a Linux host"
    elif not args.collector.exists() or not args.bpf_object.exists():
        report["reason"] = "release collector or BPF object is missing"
    else:
        with tempfile.TemporaryDirectory(prefix="zro-observer-matrix-") as directory:
            root = Path(directory)
            socket_path = root / "collector.sock"
            output_path = root / "persistent-output.bin"
            worker_command = json.dumps([sys.executable, str(ROOT / "scripts" / "linux_observer_worker.py"), "--port", "18080", "--output", str(output_path)])
            environment = os.environ.copy()
            environment.update({"ZRO_BPF_OBJECT": str(args.bpf_object), "ZRO_WORKER_COMMAND": worker_command, "ZRO_GATEWAY_UID": str(os.getuid()), "ZRO_SOCKET_MODE": "0660"})
            process = subprocess.Popen([str(args.collector), "--socket", str(socket_path)], cwd=ROOT, env=environment, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                wait_for_socket(socket_path, process)
                status = asyncio.run(rpc(str(socket_path), {"operation": "status"}))
                report["status_response"] = status
                if status.get("status", {}).get("production_usable") is not True:
                    report["reason"] = "collector is not production usable on this host"
                else:
                    report["cases"] = [asyncio.run(run_case(str(socket_path), case)) for case in ("safe", "fork", "disk", "egress")]
                    report["status"] = "PASS" if all(item["status"] in {"PASS", "POLICY_REJECTED"} for item in report["cases"]) else "FAIL"
            except (OSError, RuntimeError, TimeoutError) as error:
                report["reason"] = str(error)
            finally:
                stop_process(process)
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
