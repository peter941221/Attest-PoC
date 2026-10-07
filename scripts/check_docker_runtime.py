from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys


IMAGE = "zro-attest-poc:0.5.0"
CHECK = """import json, os, pathlib, resource
from inference_service.app import app
root_write = True
try:
    pathlib.Path('/app/.zro-root-write').write_text('unexpected')
except OSError:
    root_write = False
pathlib.Path('/tmp/zro-runtime-check').write_text('tmpfs-ok')
status = dict(line.split(':', 1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
def cgroup(name):
    try:
        return pathlib.Path('/sys/fs/cgroup', name).read_text().strip()
    except OSError:
        return 'unknown'
mount_type = next((line.split()[2] for line in pathlib.Path('/proc/mounts').read_text().splitlines() if line.split()[1] == '/tmp'), 'unknown')
print(json.dumps({'application_version': app.version, 'uid': os.getuid(), 'root_write_succeeded': root_write, 'tmp_write_succeeded': True,
    'tmp_mount_type': mount_type, 'capabilities': status.get('CapEff', '').strip(),
    'no_new_privileges': status.get('NoNewPrivs', '').strip(), 'core_limit': resource.getrlimit(resource.RLIMIT_CORE)[0],
    'memory_limit': cgroup('memory.max'), 'swap_limit': cgroup('memory.swap.max'), 'pids_limit': cgroup('pids.max'),
    'network_interfaces': sorted(os.listdir('/sys/class/net'))}))
"""


def validate_evidence(evidence: dict) -> None:
    if type(evidence.get("uid")) is not int or evidence["uid"] == 0:
        raise ValueError("Container must run as non-root")
    expected = {"application_version": "0.5.0", "root_write_succeeded": False, "tmp_write_succeeded": True, "tmp_mount_type": "tmpfs", "capabilities": "0000000000000000", "no_new_privileges": "1", "core_limit": 0, "memory_limit": "134217728", "swap_limit": "0", "pids_limit": "64", "network_interfaces": ["lo"]}
    for field, value in expected.items():
        if evidence.get(field) != value:
            raise ValueError(f"Runtime boundary mismatch: {field}")


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the Zro Docker runtime boundary")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--skip-build", action="store_true")
    arguments = parser.parse_args()
    if shutil.which("docker") is None:
        print("BLOCKED: docker CLI is not installed", file=sys.stderr)
        return 2
    info = run(["docker", "info"])
    if info.returncode != 0:
        print("BLOCKED: Docker Linux daemon is unavailable", file=sys.stderr)
        print(info.stderr.strip(), file=sys.stderr)
        return 2
    if not arguments.skip_build:
        build = run(["docker", "build", "-t", arguments.image, "."])
        if build.returncode != 0:
            print(build.stdout, end="")
            print(build.stderr, end="", file=sys.stderr)
            return build.returncode
    result = run([
        "docker", "run", "--rm", "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--memory", "128m", "--memory-swap", "128m", "--pids-limit", "64",
        "--ulimit", "core=0", "--network", "none",
        arguments.image, "python", "-c", CHECK,
    ])
    if result.returncode != 0:
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        return result.returncode
    try:
        evidence = json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        print("FAIL: container did not emit JSON runtime evidence", file=sys.stderr)
        print(result.stdout, end="")
        return 1
    print(json.dumps(evidence, sort_keys=True))
    try:
        validate_evidence(evidence)
    except ValueError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: non-root/read-only/tmpfs + bounded memory/pids + no swap/core/egress/capabilities")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
