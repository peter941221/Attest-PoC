from __future__ import annotations
import argparse
from pathlib import Path
from zro_attest.manifest import write_json

def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the PoC runtime policy manifest")
    parser.add_argument("--output", type=Path, default=Path("manifests/runtime_manifest.json"))
    parser.add_argument("--engine", default="mock-inference-v0.1.0", help="Pinned engine identity; declarations are not runtime evidence")
    args = parser.parse_args()
    write_json(args.output, {"manifest_version": "0.1.0", "runtime_id": "zro-poc-runtime", "engine": args.engine, "rootfs_mode": "read-only", "tmpfs_mounts": ["/tmp"], "swap_disabled": True, "log_request_body": False, "log_response_body": False, "policy": {"allow_persistent_disk_write": False, "allow_unknown_network_egress": False, "allow_request_body_logging": False, "allow_response_body_logging": False}})
    print(f"Runtime manifest written to {args.output}")

if __name__ == "__main__":
    main()
