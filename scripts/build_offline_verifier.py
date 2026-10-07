from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def build_verifier(output: Path) -> str:
    files = {}
    for path in sorted((ROOT / "zro_attest").glob("*.py")):
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes().replace(b"\r\n", b"\n")
    for name in ("proxy/__init__.py", "proxy/verifier.py", "audit_harness/__init__.py", "audit_harness/provider.py", "audit_harness/rpc.py", "audit_harness/rpc_provider.py", "scripts/verify_evidence_pack.py", "scripts/verify_release_manifest.py"):
        path = ROOT / name
        files[name] = path.read_bytes().replace(b"\r\n", b"\n") if path.is_file() else b""
    files["scripts/__init__.py"] = b""
    files["__main__.py"] = b"from scripts.verify_evidence_pack import main\nraise SystemExit(main())\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, content in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, content)
    return "sha256:" + hashlib.sha256(output.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a deterministic offline Python verifier source archive; Python and pinned cryptography remain customer-controlled runtime prerequisites")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(build_verifier(args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
