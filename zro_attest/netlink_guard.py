from __future__ import annotations

from pathlib import Path
from typing import Any

from zro_attest.audit_v5 import validate_digest

GUARD_HOOKS = ["guard_socket_create", "guard_socket_bind", "guard_socket_connect", "guard_socket_destination", "guard_socket_options", "guard_netlink_query"]
GUARD_FIELDS = frozenset({"version", "enforcement", "namespace_inode", "object_digest", "attached_hooks", "allowed_protocol", "allowed_message_types", "message_bytes", "denied_operations", "allowed_queries"})


def validate_netlink_guard(value: Any, namespace_inode: int, expected_digest: str | None) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != GUARD_FIELDS:
        raise ValueError("Missing or unsupported netlink guard evidence")
    if value["version"] != "netlink-query-v1" or value["enforcement"] != "bpf-lsm-copied-message":
        raise ValueError("Unsupported netlink guard enforcement")
    if type(value["namespace_inode"]) is not int or value["namespace_inode"] <= 0 or value["namespace_inode"] != namespace_inode:
        raise ValueError("Netlink guard namespace mismatch")
    validate_digest(value["object_digest"])
    validate_digest(expected_digest or "")
    if value["object_digest"] != expected_digest:
        raise ValueError("Netlink guard object is not customer-pinned")
    if value["attached_hooks"] != GUARD_HOOKS or value["allowed_message_types"] != [18, 22] or any(type(message) is not int for message in value["allowed_message_types"]):
        raise ValueError("Unsupported netlink guard coverage")
    for field, expected in (("allowed_protocol", 0), ("message_bytes", 20), ("denied_operations", 0)):
        if type(value[field]) is not int or value[field] != expected:
            raise ValueError("Invalid netlink guard state: " + field)
    if type(value["allowed_queries"]) is not int or value["allowed_queries"] < 0:
        raise ValueError("Invalid netlink query count")
    return value


def inspect_netlink_guard_readiness(lsm_path: Path = Path("/sys/kernel/security/lsm")) -> dict[str, Any]:
    try:
        modules = lsm_path.read_text(encoding="ascii").strip().split(",")
    except (OSError, UnicodeError):
        return {"status":"BLOCKED", "reason":"ACTIVE_LSM_UNREADABLE", "bpf_lsm_active":False, "production_usable":False}
    active = "bpf" in modules
    return {"status":"PREREQUISITE_PRESENT" if active else "BLOCKED", "reason":"REAL_LOAD_AND_ATTACH_REQUIRED" if active else "BPF_LSM_NOT_ACTIVE", "active_lsm":modules, "bpf_lsm_active":active, "production_usable":False}
