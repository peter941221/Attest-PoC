from __future__ import annotations

import argparse
import errno
import json
import mmap
import socket
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from zro_attest.network_isolation import inspect_network_isolation, require_unprivileged_worker


def probe_private_network(host_namespace_inode: int) -> dict[str, object]:
    isolation = inspect_network_isolation(host_namespace_inode)
    require_unprivileged_worker()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        with socket.create_connection(listener.getsockname(), timeout=2), listener.accept()[0]:
            loopback_connected = True
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        external_errno = connection.connect_ex(("198.51.100.1", 443))
    try:
        with mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC):
            executable_write_denied = False
    except OSError as error:
        executable_write_denied = error.errno in (errno.EPERM, errno.EACCES)
    return {
        "report_version": "private-network-probe-v1", "network_isolation": isolation,
        "loopback_connected": loopback_connected, "external_connect_errno": external_errno,
        "external_connect_denied": external_errno == errno.ENETUNREACH,
        "worker_zero_capabilities": True, "executable_write_denied": executable_write_denied,
        "status": "PASS" if loopback_connected and external_errno == errno.ENETUNREACH and executable_write_denied else "FAIL",
        "acceptance_level": "network-sandbox-only", "production_usable": False,
        "inference_executed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-namespace-inode", type=int, required=True)
    arguments = parser.parse_args()
    try:
        result = probe_private_network(arguments.host_namespace_inode)
    except (OSError, ValueError) as error:
        result = {"status": "BLOCKED", "production_usable": False, "error_type": type(error).__name__, "reason": str(error)}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
