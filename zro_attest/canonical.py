from __future__ import annotations

import hashlib
import json
import math
import struct
from typing import Any


def _frame(value: bytes) -> bytes:
    return len(value).to_bytes(8, "big") + value


def canonical_value(value: Any) -> bytes:
    if value is None:
        return b"n"
    if type(value) is bool:
        return b"t" if value else b"f"
    if type(value) is int:
        return b"i" + _frame(str(value).encode("ascii"))
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Non-finite JSON numbers are forbidden")
        return b"d" + struct.pack(">d", value)
    if type(value) is str:
        return b"s" + _frame(value.encode("utf-8"))
    if type(value) is list:
        return b"a" + len(value).to_bytes(8, "big") + b"".join(canonical_value(item) for item in value)
    if type(value) is dict and all(type(key) is str for key in value):
        keys = sorted(value)
        return b"o" + len(keys).to_bytes(8, "big") + b"".join(canonical_value(key) + canonical_value(value[key]) for key in keys)
    raise ValueError("Unsupported JSON value")


def response_commitment(body: dict[str, Any]) -> str:
    if type(body) is not dict:
        raise ValueError("Response must be a JSON object")
    return "sha256:" + hashlib.sha256(b"zro-response-v1\0" + canonical_value(body)).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def decode_json_object(data: bytes, *, limit: int = 2 * 1024 * 1024) -> dict[str, Any]:
    if len(data) > limit:
        raise ValueError("JSON body exceeds capacity")
    def reject_constant(value: str) -> None:
        raise ValueError("Non-finite JSON numbers are forbidden")
    value = json.loads(data, object_pairs_hook=_unique_object, parse_constant=reject_constant)
    if type(value) is not dict:
        raise ValueError("JSON body must be an object")
    canonical_value(value)
    return value
