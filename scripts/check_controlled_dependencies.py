from __future__ import annotations

import argparse
from email.parser import BytesParser
import hashlib
import io
import json
import re
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any


MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_WHEEL_BYTES = 32 * 1024 * 1024
SGLANG_VERSION = "0.5.19"


def dependency_declarations(metadata: dict[str, Any], name: str) -> list[str]:
    information = metadata.get("info")
    if not isinstance(information, dict):
        raise ValueError("Missing package metadata")
    requirements = information.get("requires_dist")
    if not isinstance(requirements, list) or any(type(item) is not str for item in requirements):
        raise ValueError("Missing dependency declarations")
    return [item for item in requirements if re.match(r"^" + re.escape(name) + r"(?=[\s\[<>=!~;(]|$)", item, re.IGNORECASE)]


def read_exact_dependency(metadata: dict[str, Any], name: str) -> str:
    declarations = dependency_declarations(metadata, name)
    if len(declarations) != 1:
        raise ValueError("Expected one unconditional exact dependency: " + name)
    match = re.fullmatch(re.escape(name) + r"\s*==\s*([0-9]+\.[0-9]+\.[0-9]+)", declarations[0], re.IGNORECASE)
    if match is None:
        raise ValueError("Unsupported dependency declaration: " + name)
    return match.group(1)


def analyze_pins(sglang: dict[str, Any], torchaudio: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "report_version": "controlled-dependency-preflight-v1",
        "acceptance_level": "direct-pinned-dependencies-only",
        "production_usable": False,
        "full_dependency_resolution": False,
        "inference_executed": False,
        "environment_modified": False,
        "status": "BLOCKED",
    }
    try:
        if sglang.get("info", {}).get("version") != SGLANG_VERSION:
            raise ValueError("SGLang metadata version mismatch")
        torch_version = read_exact_dependency(sglang, "torch")
        audio_version = read_exact_dependency(sglang, "torchaudio")
        if torchaudio.get("info", {}).get("version") != audio_version:
            raise ValueError("TorchAudio metadata version mismatch")
        audio_torch = read_exact_dependency(torchaudio, "torch") if dependency_declarations(torchaudio, "torch") else None
    except (ValueError, AttributeError) as error:
        result["reason"] = str(error)
        return result
    result["declared_pins"] = {
        "sglang": SGLANG_VERSION, "sglang_requires_torch": torch_version,
        "sglang_requires_torchaudio": audio_version, "torchaudio_requires_torch": audio_torch,
    }
    if audio_torch is None:
        result["status"] = "UNDECLARED_TORCH_COMPATIBILITY"
        result["reason"] = "The wheel declares no Torch constraint; compatibility must be measured, not inferred from different release numbers"
        return result
    result["status"] = "PIN_CONFLICT" if torch_version != audio_torch else "NO_DIRECT_CONFLICT"
    result["reason"] = (
        "One interpreter cannot satisfy both exact Torch versions; do not bypass the resolver with --no-deps"
        if torch_version != audio_torch else
        "Only the selected exact pins agree; full dependency resolution and model execution are still required"
    )
    return result


def select_linux_wheel(metadata: dict[str, Any], name: str, version: str) -> dict[str, Any]:
    files = metadata.get("urls")
    if not isinstance(files, list):
        raise ValueError("Missing wheel declarations")
    candidates = [item for item in files if isinstance(item, dict) and re.fullmatch(re.escape(name + "-" + version) + r"-cp312-cp312-manylinux_[0-9_]+_x86_64\.whl", str(item.get("filename", "")))]
    if len(candidates) != 1:
        raise ValueError("Expected one Linux x86_64 CPython 3.12 wheel")
    wheel = candidates[0]
    address = urllib.parse.urlsplit(wheel.get("url", ""))
    digest = wheel.get("digests", {}).get("sha256", "")
    if address.scheme != "https" or address.netloc != "files.pythonhosted.org" or address.query or address.fragment or address.username:
        raise ValueError("Wheel URL must use the public PyPI artifact host")
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or type(wheel.get("size")) is not int or not 0 < wheel["size"] <= MAX_WHEEL_BYTES or wheel.get("yanked") is not False:
        raise ValueError("Invalid or oversized wheel declaration")
    return wheel


def parse_wheel_metadata(contents: bytes, wheel: dict[str, Any], name: str, version: str) -> dict[str, Any]:
    if len(contents) != wheel["size"] or len(contents) > MAX_WHEEL_BYTES or hashlib.sha256(contents).hexdigest() != wheel["digests"]["sha256"]:
        raise ValueError("Wheel length or digest mismatch")
    with zipfile.ZipFile(io.BytesIO(contents)) as archive:
        entries = [item for item in archive.infolist() if item.filename.endswith(".dist-info/METADATA")]
        if len(entries) != 1 or entries[0].file_size > MAX_METADATA_BYTES:
            raise ValueError("Invalid or oversized wheel metadata")
        information = BytesParser().parsebytes(archive.read(entries[0]))
    if information.get_all("Name") != [name] or information.get_all("Version") != [version]:
        raise ValueError("Wheel package identity mismatch")
    return {"info": {"name": name, "version": version, "requires_dist": information.get_all("Requires-Dist", [])}}


def fetch_metadata(name: str, version: str) -> tuple[dict[str, Any], dict[str, str]]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=20) as response:
        contents = response.read(MAX_METADATA_BYTES + 1)
    if len(contents) > MAX_METADATA_BYTES:
        raise ValueError("Package metadata exceeds capacity")
    metadata = json.loads(contents)
    if not isinstance(metadata, dict):
        raise ValueError("Package metadata must be an object")
    source = {"url": url, "sha256": "sha256:" + hashlib.sha256(contents).hexdigest()}
    if isinstance(metadata.get("info"), dict) and metadata["info"].get("requires_dist") is None:
        wheel = select_linux_wheel(metadata, name, version)
        with urllib.request.urlopen(wheel["url"], timeout=20) as response:
            wheel_contents = response.read(MAX_WHEEL_BYTES + 1)
        metadata = parse_wheel_metadata(wheel_contents, wheel, name, version)
        source.update({"wheel_filename": wheel["filename"], "wheel_sha256": "sha256:" + wheel["digests"]["sha256"]})
    return metadata, source


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only check of the pinned SGLang/TorchAudio dependency declarations, not a runtime acceptance test")
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()
    try:
        sglang, sglang_source = fetch_metadata("sglang", SGLANG_VERSION)
        audio_version = read_exact_dependency(sglang, "torchaudio")
        audio, audio_source = fetch_metadata("torchaudio", audio_version)
        result = analyze_pins(sglang, audio)
        result["sources"] = [sglang_source, audio_source]
    except Exception as error:
        result = {"report_version": "controlled-dependency-preflight-v1", "status": "BLOCKED", "production_usable": False, "environment_modified": False, "inference_executed": False, "full_dependency_resolution": False, "error_type": type(error).__name__}
    encoded = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if arguments.output:
        arguments.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if result["status"] in {"NO_DIRECT_CONFLICT", "UNDECLARED_TORCH_COMPATIBILITY"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
