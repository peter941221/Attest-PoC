from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

def create_audit_summary(session_id: str, model_manifest_digest: str, runtime_manifest_digest: str, *, persistent_disk_writes: int = 0, network_egress_violations: int = 0, request_body_logged: bool = False, response_body_logged: bool = False) -> dict[str, Any]:
    return {"session_id": session_id, "model_manifest_digest": model_manifest_digest, "runtime_manifest_digest": runtime_manifest_digest, "started_at": utc_now(), "ended_at": utc_now(), "persistent_disk_writes": persistent_disk_writes, "tmpfs_writes": 0, "network_egress_total": 0, "network_egress_allowed": 0, "network_egress_violations": network_egress_violations, "request_body_logged": request_body_logged, "response_body_logged": response_body_logged, "status": "success"}

def digest_audit_summary(summary: dict[str, Any]) -> str:
    encoded = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()