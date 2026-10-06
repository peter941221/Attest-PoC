from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from zro_attest.audit_v4 import validate_digest
from zro_attest.canonical import decode_json_object
from zro_attest.manifest import build_merkle_root, sha256_file


def select_mode(mode: str | None) -> str:
    selected = mode or os.environ.get("ZRO_MODE", "strict")
    if selected not in {"strict", "diagnostic", "post-audit"}:
        raise ValueError("ZRO_MODE must be strict, diagnostic, or post-audit")
    return selected


def load_manifest(path: str | Path, *, model: bool) -> tuple[str, dict[str, Any]]:
    if Path(path).stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Manifest exceeds capacity")
    raw = Path(path).read_bytes()
    value = decode_json_object(raw)
    if value.get("manifest_version") != "0.1.0":
        raise ValueError("Unsupported manifest version")
    if model:
        files = value.get("files")
        source = value.get("model_source", "")
        if not isinstance(files, list) or not files or not source.startswith("local://"):
            raise ValueError("Model manifest requires local files")
        root = Path(source[8:]).resolve(strict=True)
        names = []
        hashes = []
        for entry in files:
            relative = Path(entry["path"])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("Unsafe model manifest path")
            target = (root / relative).resolve(strict=True)
            if not target.is_relative_to(root) or not target.is_file():
                raise ValueError("Model file escapes manifest root")
            if entry["size_bytes"] != target.stat().st_size or entry["sha256"] != sha256_file(target):
                raise ValueError("Model file identity mismatch")
            names.append(relative.as_posix())
            hashes.append(entry["sha256"])
        actual_names = sorted(item.relative_to(root).as_posix() for item in root.rglob("*") if item.is_file())
        if names != sorted(set(names)) or names != actual_names or value.get("merkle_root") != "sha256:" + build_merkle_root(hashes):
            raise ValueError("Model manifest coverage mismatch")
    elif not isinstance(value.get("engine"), str) or value["engine"].startswith("mock") or value.get("policy") != {
        "allow_persistent_disk_write": False,
        "allow_unknown_network_egress": False,
        "allow_request_body_logging": False,
        "allow_response_body_logging": False,
    }:
        raise ValueError("Strict runtime manifest must declare the real engine and retention policy")
    return "sha256:" + hashlib.sha256(raw).hexdigest(), value


def trusted_digests(values: dict[str, str]) -> dict[str, str]:
    for field in ("model_manifest_digest", "runtime_manifest_digest"):
        validate_digest(values.get(field))
    return dict(values)
