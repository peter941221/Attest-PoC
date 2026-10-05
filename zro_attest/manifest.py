from __future__ import annotations
import hashlib
import json
from pathlib import Path
from typing import Iterable

CHUNK_SIZE = 4 * 1024 * 1024

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_handle:
        while chunk := file_handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()

def build_merkle_root(hashes: Iterable[str]) -> str:
    level = [bytes.fromhex(value) for value in hashes]
    if not level:
        return hashlib.sha256(b"empty").hexdigest()
    while len(level) > 1:
        next_level = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(hashlib.sha256(left + right).digest())
        level = next_level
    return level[0].hex()

def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")