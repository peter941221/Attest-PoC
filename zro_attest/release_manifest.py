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
