from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zro_attest.release_manifest import file_digest, public_key_fingerprint, verify_manifest


def read_key(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw
    text = raw.strip()
    if len(text) == 64:
        return bytes.fromhex(text.decode("ascii"))
    decoded = base64.b64decode(text, validate=True)
    if len(decoded) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return decoded


def parse_artifact(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("artifact must use NAME=PATH")
    return name, Path(path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a signed Zro release manifest offline")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--expected-public-key-fingerprint")
    parser.add_argument("--file", dest="artifacts", action="append", type=parse_artifact, default=[], metavar="NAME=PATH")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    public_key = read_key(args.public_key_file)
    verify_manifest(manifest, args.signature.read_text(encoding="ascii").strip(), public_key)
    expected = manifest.get("files")
    if not isinstance(expected, dict):
        raise ValueError("release manifest files must be an object")
    if manifest.get("manifest_version") == "release-manifest-v2":
        required = manifest.get("required_artifacts")
        roles = manifest.get("artifact_roles")
        toolchain = manifest.get("build_toolchain")
        if not isinstance(required, list) or sorted(required) != sorted(expected):
            raise ValueError("release manifest required_artifacts mismatch")
        if not isinstance(roles, dict) or set(roles) != set(expected):
            raise ValueError("release manifest artifact_roles mismatch")
        if not {"collector", "bpf-co-re", "offline-verifier"}.issubset(set(roles.values())):
            raise ValueError("release manifest is missing required production artifact roles")
        if not isinstance(toolchain, dict):
            raise ValueError("release manifest build_toolchain must be an object")
        if manifest.get("observer_version") != "observer-envelope-v2":
            raise ValueError("release manifest observer version mismatch")
        actual_fingerprint = public_key_fingerprint(public_key)
        if manifest.get("public_key_fingerprint") != actual_fingerprint:
            raise ValueError("release manifest public key fingerprint mismatch")
        if args.expected_public_key_fingerprint and args.expected_public_key_fingerprint != actual_fingerprint:
            raise ValueError("public key does not match the customer-pinned fingerprint")
    for name, path in args.artifacts:
        if expected.get(name) != file_digest(path):
            raise ValueError(f"release artifact digest mismatch: {name}")
    print("RELEASE_MANIFEST: VERIFIED")


if __name__ == "__main__":
    main()
