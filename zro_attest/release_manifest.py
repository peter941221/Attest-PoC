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


def build_release_manifest(*, source_revision: str, files: Mapping[str, str | Path], coverage_scope: str, build_instructions: Sequence[str] = (), known_limitations: Sequence[str] = ()) -> dict[str, object]:
    if not source_revision or not coverage_scope or not files:
        raise ValueError("Release manifest requires source revision, coverage scope, and files")
    if any(not name or name.startswith("/") or ".." in Path(name).parts for name in files):
        raise ValueError("Release artifact names must be relative")
    return {
        "manifest_version": "release-manifest-v1",
        "source_revision": source_revision,
        "coverage_scope": coverage_scope,
        "files": {name: file_digest(path) for name, path in sorted(files.items())},
        "build_instructions": list(build_instructions),
        "known_limitations": list(known_limitations),
    }
