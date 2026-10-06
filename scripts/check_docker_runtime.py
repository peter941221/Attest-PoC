from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys


IMAGE = "zro-attest-poc:0.3.0"
CHECK = """import json, os, pathlib
root_write = True
try:
    pathlib.Path('/app/.zro-root-write').write_text('unexpected')
except OSError:
    root_write = False
pathlib.Path('/tmp/zro-runtime-check').write_text('tmpfs-ok')
print(json.dumps({'uid': os.getuid(), 'root_write_succeeded': root_write, 'tmp_write_succeeded': True}))
"""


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
    if evidence["uid"] == 0:
        print("FAIL: container ran as root", file=sys.stderr)
        return 1
    if evidence["root_write_succeeded"]:
        print("FAIL: read-only root filesystem was writable", file=sys.stderr)
        return 1
    print("PASS: non-root + read-only root + writable tmpfs /tmp")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
