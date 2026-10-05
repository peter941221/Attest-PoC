from __future__ import annotations

import os
from typing import Any

from zro_attest.protocol import create_audit_summary


def audit_overrides_from_env() -> dict[str, Any]:
    return {
        "persistent_disk_writes": 1 if os.getenv("ZRO_POC_FORCE_DISK_WRITE") == "1" else 0,
        "network_egress_violations": 1 if os.getenv("ZRO_POC_FORCE_EGRESS_VIOLATION") == "1" else 0,
        "request_body_logged": os.getenv("ZRO_POC_FORCE_REQUEST_LOG") == "1",
        "response_body_logged": os.getenv("ZRO_POC_FORCE_RESPONSE_LOG") == "1",
    }


def create_session_audit(session_id: str, model_manifest_digest: str, runtime_manifest_digest: str, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    values = {"persistent_disk_writes": 0, "network_egress_violations": 0, "request_body_logged": False, "response_body_logged": False}
    if overrides:
        values.update(overrides)
    violation_count = int(values["network_egress_violations"])
    summary = create_audit_summary(session_id, model_manifest_digest, runtime_manifest_digest, **values)
    summary["network_egress_total"] = violation_count
    summary["network_egress_allowed"] = 0
    return summary