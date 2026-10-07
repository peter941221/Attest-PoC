from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any

POLICY_VERSION = "0.5.0"
LEGACY_POLICY_VERSION = "0.3.0"
PROOF_TTL_SECONDS = 300
LEGACY_PROOF_TTL_SECONDS = 60


def validate_nonce(nonce: str) -> None:
    if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{64}", nonce) is None:
        raise ValueError("Nonce must contain 64 lowercase hexadecimal characters")


def request_commitment(payload: dict[str, Any], nonce: str) -> str:
    validate_nonce(nonce)
    encoded = json.dumps({"domain": "zro-request-v1", "nonce": nonce, "payload": payload}, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class RequestContext:
    nonce: str
    commitment: str
    policy_version: str = POLICY_VERSION

    @classmethod
    def create(cls, payload: dict[str, Any], *, policy_version: str = POLICY_VERSION) -> "RequestContext":
        nonce = secrets.token_hex(32)
        return cls(nonce, request_commitment(payload, nonce), policy_version)
