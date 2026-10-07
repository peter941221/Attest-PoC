from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.verify_release_manifest import parse_artifact, read_key
from zro_attest.canonical import decode_json_object
from zro_attest.offline_evidence import verify_evidence_pack


def read_object(path: Path) -> dict:
    with path.open("rb") as stream:
        content = stream.read(32 * 1024 * 1024 + 1)
    return decode_json_object(content, limit=32 * 1024 * 1024)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify metadata-only evidence and pinned signed artifacts without an online vendor API")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--expected-public-key-fingerprint", required=True)
    parser.add_argument("--file", dest="artifacts", action="append", type=parse_artifact, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--request", type=Path, required=True, help="customer-owned request input, never copied into evidence")
    parser.add_argument("--response", type=Path, required=True, help="customer-owned response input, never copied into evidence")
    parser.add_argument("--expected-nonce", required=True, help="nonce retained from the original customer request; never trust a self-reported evidence nonce")
    parser.add_argument("--model-digest", required=True)
    parser.add_argument("--runtime-digest", required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        if len({name for name, _ in args.artifacts}) != len(args.artifacts):
            raise ValueError("duplicate release artifact")
        report = verify_evidence_pack(read_object(args.evidence), read_object(args.manifest), args.signature.read_text(encoding="ascii").strip(), read_key(args.public_key_file), args.expected_public_key_fingerprint, dict(args.artifacts), read_object(args.request), read_object(args.response), {"model_manifest_digest": args.model_digest, "runtime_manifest_digest": args.runtime_digest}, expected_nonce=args.expected_nonce)
        report.update(acceptance_level="offline-verifier-execution", independent_environment=False)
    except (OSError, ValueError, TypeError, KeyError) as error:
        report = {"status": "FAIL", "verification": "offline-evidence", "failure_type": type(error).__name__}
    if args.report:
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
