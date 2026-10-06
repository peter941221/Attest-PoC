from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zro_attest.release_manifest import build_release_manifest, canonical_manifest, sign_manifest


def parse_artifact(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("artifact must use NAME=PATH")
    return name, Path(path)


def read_key(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw
    text = raw.strip()
    if len(text) == 64:
        try:
            return bytes.fromhex(text.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as error:
            raise ValueError("key file is not raw, hex, or base64 key material") from error
    try:
        decoded = base64.b64decode(text, validate=True)
    except Exception as error:
        raise ValueError("key file is not raw, hex, or base64 key material") from error
    if len(decoded) != 32:
        raise ValueError("Ed25519 private key must be 32 bytes")
    return decoded


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and optionally sign an offline Zro release manifest")
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--coverage-scope", default="linux-request-v1")
    parser.add_argument("--file", dest="artifacts", action="append", type=parse_artifact, required=True, metavar="NAME=PATH")
    parser.add_argument("--build-instruction", action="append", default=[])
    parser.add_argument("--limitation", action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-key-file", type=Path)
    parser.add_argument("--signature-output", type=Path)
    args = parser.parse_args()
    if bool(args.private_key_file) != bool(args.signature_output):
        parser.error("--private-key-file and --signature-output must be supplied together")
    files = dict(args.artifacts)
    manifest = build_release_manifest(source_revision=args.source_revision, files=files, coverage_scope=args.coverage_scope, build_instructions=args.build_instruction, known_limitations=args.limitation)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(canonical_manifest(manifest))
    if args.private_key_file:
        args.signature_output.parent.mkdir(parents=True, exist_ok=True)
        args.signature_output.write_text(sign_manifest(manifest, read_key(args.private_key_file)) + "\n", encoding="ascii")
    print(f"Release manifest written to {args.output}")


if __name__ == "__main__":
    main()
