from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata as metadata
import json
import mmap
import os
import platform
import socket
from pathlib import Path


REQUIRED_PACKAGES = ("sglang", "torch", "transformers", "fastapi", "httpx", "pyzmq", "uvicorn")
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapAmb")
SOURCE_FILES = (
    "srt/server_args.py", "srt/entrypoints/http_server.py",
    "srt/utils/network.py", "srt/distributed/bootstrap.py",
)
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def inspect_sglang_sources(source_root: Path) -> dict[str, object]:
    report: dict[str, object] = {"files": {}, "errors": [], "uvicorn_calls": []}
    trees: dict[str, ast.Module] = {}
    for relative_path in SOURCE_FILES:
        try:
            with (source_root / relative_path).open("rb") as source:
                contents = source.read(MAX_SOURCE_BYTES + 1)
            if len(contents) > MAX_SOURCE_BYTES:
                raise ValueError("source exceeds metadata inspection bound")
            tree = ast.parse(contents.decode("utf-8"))
            report["files"][relative_path] = {
                "sha256": "sha256:" + hashlib.sha256(contents).hexdigest(),
                "size_bytes": len(contents),
            }
            trees[relative_path] = tree
        except (OSError, UnicodeError, SyntaxError, ValueError) as error:
            report["errors"].append({"file": relative_path, "error_type": type(error).__name__})
    server_tree = trees.get("srt/server_args.py")
    if server_tree is not None:
        argument_names = {
            node.target.id for parent in ast.walk(server_tree)
            if isinstance(parent, ast.ClassDef) and parent.name == "ServerArgs"
            for node in parent.body if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
        }
        report["server_declares_uds"] = "uds" in argument_names
        report["port_allocator_calls"] = [
            node.lineno for node in ast.walk(server_tree) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name) and node.func.id == "get_free_port"
        ]
    http_tree = trees.get("srt/entrypoints/http_server.py")
    if http_tree is not None:
        report["uvicorn_calls"] = [
            {"line": node.lineno, "keywords": [item.arg for item in node.keywords]}
            for node in ast.walk(http_tree) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "run"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "uvicorn"
        ]
    network_tree = trees.get("srt/utils/network.py")
    if network_tree is not None:
        report["inet_family_references"] = sorted({
            node.lineno for node in ast.walk(network_tree)
            if isinstance(node, ast.Attribute) and node.attr in {"AF_INET", "AF_INET6"}
            and isinstance(node.value, ast.Name) and node.value.id == "socket"
        })
    bootstrap_tree = trees.get("srt/distributed/bootstrap.py")
    if bootstrap_tree is not None:
        report["tcp_bootstrap_calls"] = [
            node.lineno for node in ast.walk(bootstrap_tree) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "to_tcp"
        ]
    return report


def read_process_security(status_path: Path = Path("/proc/self/status")) -> dict[str, str]:
    allowed_fields = {*CAPABILITY_FIELDS, "NoNewPrivs", "Seccomp"}
    return {
        name: value.strip() for line in status_path.read_text(encoding="ascii").splitlines()
        if ":" in line for name, value in [line.split(":", 1)] if name in allowed_fields
    }


def probe_socket_family(family: int) -> dict[str, object]:
    try:
        with socket.socket(family, socket.SOCK_STREAM):
            return {"created": True, "errno": None}
    except OSError as error:
        return {"created": False, "errno": error.errno}


def confirms_sandbox(report: dict[str, object]) -> bool:
    security = report.get("process_security", {})
    families = report.get("socket_families", {})
    return (
        isinstance(security, dict) and isinstance(families, dict)
        and type(report.get("effective_uid")) is int and report["effective_uid"] > 0
        and all(security.get(field) == "0000000000000000" for field in CAPABILITY_FIELDS)
        and security.get("NoNewPrivs") == "1" and security.get("Seccomp") == "2"
        and all(isinstance(families.get(name), dict) for name in ("AF_UNIX", "AF_INET", "AF_INET6"))
        and families["AF_UNIX"].get("created") is True
        and all(
            families[name].get("created") is False
            and families[name].get("errno") in (1, 13, 97)
            for name in ("AF_INET", "AF_INET6")
        )
        and isinstance(report.get("writable_executable_mapping"), dict)
        and report["writable_executable_mapping"].get("created") is False
        and report["writable_executable_mapping"].get("errno") in (1, 13)
    )


def inspect_sandbox() -> dict[str, object]:
    report: dict[str, object] = {
        "acceptance_level": "sandbox-profile-only", "production_usable": False,
        "effective_uid": os.geteuid(), "effective_gid": os.getegid(),
        "kernel_release": platform.release(), "process_security": read_process_security(),
        "socket_families": {
            name: probe_socket_family(getattr(socket, name))
            for name in ("AF_UNIX", "AF_INET", "AF_INET6")
        },
    }
    try:
        with mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC):
            report["writable_executable_mapping"] = {"created": True, "errno": None}
    except OSError as error:
        report["writable_executable_mapping"] = {"created": False, "errno": error.errno}
    report["gpu_device_access"] = [
        {"name": device.name, "readable": os.access(device, os.R_OK), "writable": os.access(device, os.W_OK)}
        for device in sorted(Path("/dev").glob("nvidia*")) if device.is_char_device()
    ]
    report["status"] = "SANDBOX_CONFIRMED" if confirms_sandbox(report) else "FAIL"
    return report


def inspect_runtime(model_dir: Path | None = None) -> dict[str, object]:
    packages: dict[str, str | None] = {}
    for name in REQUIRED_PACKAGES:
        try:
            packages[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            packages[name] = None
    blockers = ["NATIVE_MODEL_EXECUTION_NOT_VALIDATED"]
    if any(value is None for value in packages.values()):
        blockers.append("REQUIRED_PACKAGES_MISSING")
    if "microsoft" in platform.release().lower():
        blockers.append("WSL_IS_NOT_PRODUCTION_HOST")
    if platform.system() != "Linux":
        blockers.append("LINUX_HOST_REQUIRED")
    model_layout_present = (
        model_dir is not None and (model_dir / "config.json").is_file()
        and any(item.is_file() for item in model_dir.glob("*.safetensors"))
    )
    if not model_layout_present:
        blockers.append("MODEL_FILES_MISSING")
    sources: dict[str, object] = {}
    if packages["sglang"] is not None:
        try:
            source_root = Path(metadata.distribution("sglang").locate_file("sglang"))
            sources = inspect_sglang_sources(source_root)
            if sources["errors"]:
                blockers.append("SGLANG_SOURCE_INSPECTION_INCOMPLETE")
            calls = sources["uvicorn_calls"]
            if calls and all("uds" not in item["keywords"] and None not in item["keywords"] for item in calls):
                blockers.append("SGLANG_HTTP_CALLS_HAVE_NO_UDS_ARGUMENT")
            if sources.get("tcp_bootstrap_calls"):
                blockers.append("SGLANG_TCP_BOOTSTRAP_DETECTED")
        except (metadata.PackageNotFoundError, OSError, ValueError):
            blockers.append("SGLANG_SOURCE_INSPECTION_INCOMPLETE")
    return {
        "report_version": "controlled-runtime-preflight-v1",
        "acceptance_level": "prerequisites-only", "status": "BLOCKED",
        "production_usable": False, "kernel_release": platform.release(),
        "python_version": platform.python_version(), "packages": packages,
        "model_layout_present": model_layout_present, "sglang_source": sources,
        "blocking_reasons": blockers, "inference_executed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Metadata-only runtime inventory or isolated worker-profile probe; never production acceptance")
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--sandbox-probe", action="store_true", help="Probe the current Linux process only; run under the approved systemd worker profile")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        report = inspect_sandbox() if args.sandbox_probe else inspect_runtime(args.model_dir)
    except (OSError, AttributeError) as error:
        report = {"status": "BLOCKED", "production_usable": False, "error_type": type(error).__name__}
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["status"] == "SANDBOX_CONFIRMED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
