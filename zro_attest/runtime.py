from __future__ import annotations

import asyncio
import json
import math
import time
from contextlib import asynccontextmanager
from typing import Any


class CapacityError(RuntimeError):
    pass


class ReplayError(RuntimeError):
    pass


class ReplayGuard:
    def __init__(self, *, capacity: int = 128, lifetime: float = 600.0):
        if capacity < 1 or not math.isfinite(lifetime) or lifetime <= 0:
            raise ValueError("Invalid nonce retention limits")
        self.capacity = capacity
        self.lifetime = lifetime
        self.timers: dict[str, asyncio.TimerHandle] = {}

    def claim(self, nonce: str) -> None:
        if nonce in self.timers:
            raise ReplayError("Nonce already used")
        if len(self.timers) >= self.capacity:
            raise CapacityError("Nonce registry exhausted")
        self.timers[nonce] = asyncio.get_running_loop().call_later(self.lifetime, self.discard, nonce)

    def discard(self, nonce: str) -> None:
        timer = self.timers.pop(nonce, None)
        if timer is not None:
            timer.cancel()

    def close(self) -> None:
        for nonce in list(self.timers):
            self.discard(nonce)


class SerialGate:
    def __init__(self, *, waiting_capacity: int = 4, wait_timeout: float = 10.0):
        if waiting_capacity < 0 or not math.isfinite(wait_timeout) or wait_timeout <= 0:
            raise ValueError("Invalid admission limits")
        self.waiting_capacity = waiting_capacity
        self.wait_timeout = wait_timeout
        self.pending = 0
        self.lock = asyncio.Lock()

    @asynccontextmanager
    async def slot(self):
        if self.pending >= self.waiting_capacity + 1:
            raise CapacityError("Request capacity exhausted")
        self.pending += 1
        acquired = False
        try:
            await asyncio.wait_for(self.lock.acquire(), timeout=self.wait_timeout)
            acquired = True
            yield
        finally:
            if acquired:
                self.lock.release()
            self.pending -= 1


class AttestationStore:
    def __init__(self, capacity: int, *, max_bytes: int = 32 * 1024 * 1024):
        if capacity < 1 or max_bytes < 1:
            raise ValueError("Attestation capacity must be positive")
        self.capacity = capacity
        self.max_bytes = max_bytes
        self.total_bytes = 0
        self.sizes: dict[str, int] = {}
        self.bundles: dict[str, dict[str, Any]] = {}
        self.timers: dict[str, asyncio.TimerHandle] = {}

    def discard(self, proof_id: str) -> None:
        self.bundles.pop(proof_id, None)
        self.total_bytes -= self.sizes.pop(proof_id, 0)
        handle = self.timers.pop(proof_id, None)
        if handle is not None:
            handle.cancel()

    def prune(self) -> None:
        for proof_id, bundle in list(self.bundles.items()):
            if self.expiry(bundle) <= time.time():
                self.discard(proof_id)

    @staticmethod
    def expiry(bundle: dict[str, Any]) -> int:
        return bundle.get("expires_at", bundle.get("audit_summary", {}).get("expires_at", 0))

    def put(self, bundle: dict[str, Any]) -> None:
        self.prune()
        if len(self.bundles) >= self.capacity:
            raise CapacityError("Attestation capacity exhausted")
        expiry = self.expiry(bundle)
        if type(expiry) is not int or expiry <= time.time():
            raise ValueError("Proof expired before publication")
        proof_id = bundle["proof_id"]
        if proof_id in self.bundles:
            raise ValueError("Duplicate proof ID")
        size = len(json.dumps(bundle, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
        if self.total_bytes + size > self.max_bytes:
            raise CapacityError("Attestation byte budget exhausted")
        self.sizes[proof_id] = size
        self.total_bytes += size
        self.bundles[proof_id] = bundle
        self.timers[proof_id] = asyncio.get_running_loop().call_later(expiry - time.time(), self.discard, proof_id)

    def get(self, proof_id: str) -> dict[str, Any] | None:
        self.prune()
        return self.bundles.get(proof_id)

    def close(self) -> None:
        for proof_id in list(self.bundles):
            self.discard(proof_id)
