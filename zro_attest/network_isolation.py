from __future__ import annotations

import os
from pathlib import Path
from typing import Any


ISOLATION_VERSION = "private-loopback-v1"
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapAmb")


def validate_network_isolation(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"version", "namespace_inode", "host_namespace_inode", "interfaces", "non_loopback_routes", "inherited_fds_closed"}:
        raise ValueError("Missing or unsupported network isolation evidence")
    if value["version"] != ISOLATION_VERSION:
        raise ValueError("Unsupported network isolation version")
    for field in ("namespace_inode", "host_namespace_inode"):
        if type(value[field]) is not int or value[field] <= 0:
            raise ValueError("Invalid network namespace identity")
    if value["namespace_inode"] == value["host_namespace_inode"]:
        raise ValueError("Worker shares the host network namespace")
    if value["interfaces"] != ["lo"] or type(value["non_loopback_routes"]) is not int or value["non_loopback_routes"] != 0 or value["inherited_fds_closed"] is not True:
        raise ValueError("Network isolation is incomplete")
    return value


def inspect_network_isolation(host_namespace_inode: int, *, proc_root: Path = Path("/proc")) -> dict[str, Any]:
    namespace_inode = (proc_root / "self/ns/net").stat().st_ino
    interfaces = sorted(line.split(":", 1)[0].strip() for line in (proc_root / "self/net/dev").read_text(encoding="ascii").splitlines() if ":" in line)
    ipv4_routes = (proc_root / "self/net/route").read_text(encoding="ascii").splitlines()[1:]
    ipv6_routes = (proc_root / "self/net/ipv6_route").read_text(encoding="ascii").splitlines()
    non_loopback_routes = sum(line.split()[0] != "lo" for line in ipv4_routes if line.strip()) + sum(line.split()[-1] != "lo" for line in ipv6_routes if line.strip())
    inherited_sockets = [descriptor.name for descriptor in (proc_root / "self/fd").iterdir() if descriptor.name.isdecimal() and int(descriptor.name) >= 3 and _is_socket(descriptor)]
    return validate_network_isolation({
        "version": ISOLATION_VERSION, "namespace_inode": namespace_inode,
        "host_namespace_inode": host_namespace_inode, "interfaces": interfaces,
        "non_loopback_routes": non_loopback_routes, "inherited_fds_closed": not inherited_sockets,
    })


def _is_socket(path: Path) -> bool:
    try:
        return os.readlink(path).startswith("socket:[")
    except FileNotFoundError:
        return False


def require_unprivileged_worker(status_path: Path = Path("/proc/self/status")) -> None:
    fields = dict(line.split(":", 1) for line in status_path.read_text(encoding="ascii").splitlines() if ":" in line)
    uids = fields.get("Uid", "").split()
    if len(uids) != 4 or any(int(uid) == 0 for uid in uids) or any(field not in fields or int(fields[field].strip(), 16) != 0 for field in CAPABILITY_FIELDS) or fields.get("NoNewPrivs", "").strip() != "1":
        raise ValueError("Worker must be non-root with zero capabilities and NoNewPrivileges")
