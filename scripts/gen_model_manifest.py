from __future__ import annotations
import argparse
from pathlib import Path
from zro_attest.manifest import build_merkle_root, sha256_file, write_json

def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a deterministic model manifest")
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("manifests/model_manifest.json"))
    args = parser.parse_args()
    root = args.model_dir.resolve(strict=True)
    files = []
    for path in sorted((item for item in root.rglob("*") if item.is_file()), key=lambda item: item.relative_to(root).as_posix()):
        files.append({"path": path.relative_to(root).as_posix(), "size_bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = {"manifest_version": "0.1.0", "model_id": root.name, "model_source": f"local://{root.as_posix()}", "hash_algorithm": "sha256", "merkle_root": f"sha256:{build_merkle_root(item['sha256'] for item in files)}", "files": files}
    write_json(args.output, manifest)
    print(f"Model manifest written to {args.output}")

if __name__ == "__main__":
    main()
