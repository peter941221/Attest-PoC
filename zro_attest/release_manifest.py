from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Mapping, Sequence


def canonical_manifest(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def file_digest(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def public_key_fingerprint(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def sign_manifest(value: Mapping[str, object], private_key: bytes) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(private_key)
    return base64.b64encode(key.sign(canonical_manifest(value))).decode("ascii")


def verify_manifest(value: Mapping[str, object], signature: str, public_key: bytes) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(base64.b64decode(signature, validate=True), canonical_manifest(value))
    except Exception as error:
        raise ValueError("release manifest signature mismatch") from error


def build_release_manifest(*, source_revision: str, files: Mapping[str, str | Path], coverage_scope: str, build_instructions: Sequence[str] = (), known_limitations: Sequence[str] = (), manifest_version: str = "release-manifest-v2", release_id: str = "", source_tree_digest: str = "", build_toolchain: Mapping[str, str] | None = None, dependency_lockfiles: Sequence[str] = (), artifact_roles: Mapping[str, str] | None = None, public_key_fingerprint: str = "") -> dict[str, object]:
    if not source_revision or not coverage_scope or not files:
        raise ValueError("Release manifest requires source revision, coverage scope, and files")
    if any(not name or name.startswith("/") or ".." in Path(name).parts for name in files):
        raise ValueError("Release artifact names must be relative")
    if manifest_version not in {"release-manifest-v1", "release-manifest-v2"}:
        raise ValueError("Unsupported release manifest version")
    roles = dict(artifact_roles or {})
    if any(name not in files for name in roles):
        raise ValueError("Artifact role references an unknown file")
    manifest: dict[str, object] = {
        "manifest_version": manifest_version,
        "source_revision": source_revision,
        "coverage_scope": coverage_scope,
        "files": {name: file_digest(path) for name, path in sorted(files.items())},
        "build_instructions": list(build_instructions),
        "known_limitations": list(known_limitations),
    }
    if manifest_version == "release-manifest-v2":
        manifest.update({
            "release_id": release_id or source_revision,
            "source_tree_digest": source_tree_digest,
            "observer_version": "observer-envelope-v2",
            "build_toolchain": dict(sorted((build_toolchain or {}).items())),
            "dependency_lockfiles": sorted(set(dependency_lockfiles)),
            "required_artifacts": sorted(files),
            "artifact_roles": {name: roles.get(name, "unspecified") for name in sorted(files)},
            "public_key_fingerprint": public_key_fingerprint,
        })
    return manifest


PRODUCTION_ARTIFACT_ROLES = frozenset({
    "collector", "bpf-co-re", "sp1-guest", "sp1-host", "offline-verifier",
    "collector-lockfile", "proof-lockfile", "systemd-unit", "coverage-declaration",
    "netlink-guard-object",
})


def validate_production_manifest(manifest: Mapping[str, object]) -> None:
    from zro_attest.audit_v5 import validate_digest
    if manifest.get("manifest_version") != "release-manifest-v2" or manifest.get("observer_version") != "observer-envelope-v2":
        raise ValueError("production release requires v2 manifest and observer")
    files = manifest.get("files")
    roles = manifest.get("artifact_roles")
    required = manifest.get("required_artifacts")
    if not isinstance(files, dict) or not isinstance(roles, dict) or set(files) != set(roles):
        raise ValueError("production artifact inventory mismatch")
    if not isinstance(required, list) or any(not isinstance(name, str) for name in required) or sorted(required) != sorted(files):
        raise ValueError("production required_artifacts mismatch")
    if any(not isinstance(role, str) for role in roles.values()) or not PRODUCTION_ARTIFACT_ROLES.issubset(set(roles.values())):
        raise ValueError("production release is missing required artifact roles")
    for field in ("source_tree_digest", "public_key_fingerprint"):
        validate_digest(manifest.get(field, ""))
    for digest in files.values():
        validate_digest(digest)
    toolchain = manifest.get("build_toolchain")
    if not isinstance(toolchain, dict) or not all(isinstance(toolchain.get(name), str) and toolchain[name] for name in ("rust", "clang", "bpftool")):
        raise ValueError("production release must pin Rust, clang and bpftool versions")
    lockfiles = manifest.get("dependency_lockfiles")
    required_locks = {name for name, role in roles.items() if role in {"collector-lockfile", "proof-lockfile"}}
    if not isinstance(lockfiles, list) or any(not isinstance(name, str) or name not in files for name in lockfiles) or not required_locks.issubset(set(lockfiles)):
        raise ValueError("production lockfiles must be included as signed artifacts")
    for field in ("build_instructions", "known_limitations"):
        value = manifest.get(field)
        if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item for item in value):
            raise ValueError("production release requires reproducible build instructions and limitations")
    if manifest.get("coverage_scope") != "linux-request-v1" or not manifest.get("source_revision"):
        raise ValueError("production coverage or source revision is missing")
