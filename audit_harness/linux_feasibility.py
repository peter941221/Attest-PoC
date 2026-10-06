from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import time
import urllib.request
from pathlib import Path
from typing import Any


def _read_io(pid: int) -> dict[str, int] | None:
    try:
        return {key: int(value) for key, value in (line.split(":", 1) for line in Path(f"/proc/{pid}/io").read_text().splitlines())}
    except (OSError, ValueError):
        return None


def assess_linux_observation(*, sglang_pid: int | None = None, sglang_url: str | None = None) -> dict[str, Any]:
    report = {"status": "OBSERVATION_UNKNOWN", "platform": platform.system(), "privileges_changed": False, "tools": {tool: shutil.which(tool) is not None for tool in ("auditctl", "bpftrace", "strace")}, "complete": False, "scope": "feasibility-only", "limitations": ["No configured independent request observer", "Process IO counters do not identify paths, network destinations, logs, or GPU residue"]}
    if platform.system() != "Linux":
        report["reason"] = "Linux/WSL execution required"
        return report
    report["uid"] = os.geteuid()
    try:
        status = Path("/proc/self/status").read_text()
        cap_line = next(line for line in status.splitlines() if line.startswith("CapEff:"))
        report["effective_capabilities"] = cap_line.split()[1]
        report["ptrace_scope"] = Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
    except (OSError, StopIteration):
        report["kernel_metadata_readable"] = False
    report["trace_events_readable"] = os.access("/sys/kernel/tracing/available_events", os.R_OK)
    try:
        memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        report["host_swap_total_bytes"] = int(memory["SwapTotal"].split()[0]) * 1024
    except (OSError, ValueError, KeyError):
        report["host_swap_total_bytes"] = "unknown"
    if sglang_pid is not None:
        before = _read_io(sglang_pid)
        report["process_io_readable"] = before is not None
        try:
            arguments = Path(f"/proc/{sglang_pid}/cmdline").read_bytes().decode().split("\0")
            if "--host" in arguments:
                report["observed_listener_host"] = arguments[arguments.index("--host") + 1]
        except (OSError, ValueError, IndexError):
            report["observed_listener_host"] = "unknown"
        report["external_reachability_checked"] = False
        report["service_restart_performed"] = False
        if sglang_url is not None:
            started = time.monotonic()
            payload = {"model": "Qwen2.5-0.5B-Instruct", "messages": [{"role": "user", "content": "Reply with OK."}], "max_tokens": 8, "stream": False}
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                request = urllib.request.Request(sglang_url.rstrip("/") + "/v1/chat/completions", data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
                with opener.open(request, timeout=120) as response:
                    body = response.read(2 * 1024 * 1024 + 1)
                    if len(body) > 2 * 1024 * 1024:
                        raise ValueError("Response exceeds capacity")
                    value = json.loads(body)
                    report["real_response_received"] = response.status == 200 and isinstance(value.get("choices"), list)
                    report["response_digest"] = "sha256:" + hashlib.sha256(body).hexdigest()
            except (OSError, ValueError):
                report["real_response_received"] = False
            report["request_seconds"] = round(time.monotonic() - started, 3)
            after = _read_io(sglang_pid)
            if before is not None and after is not None:
                report["process_io_delta"] = {key: after[key] - before[key] for key in before.keys() & after.keys()}
    report["reason"] = "Observer tool selection and any additional privileges require separate approval"
    return report
