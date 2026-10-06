from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any, Awaitable, Callable

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc import CollectorRpcError, read_frame, write_frame
from zro_attest.canonical import response_commitment


class UnixCollectorProvider:
    def __init__(self, socket_path: str, *, timeout_seconds: float = 5.0) -> None:
        if not socket_path or timeout_seconds <= 0:
            raise ValueError("invalid collector provider configuration")
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            return await asyncio.wait_for(asyncio.open_unix_connection(self.socket_path), timeout=self.timeout_seconds)
        except (OSError, asyncio.TimeoutError) as error:
            raise ObservationError("Collector RPC unavailable") from error

    async def _request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, message: dict[str, Any]) -> dict[str, Any]:
        try:
            await asyncio.wait_for(write_frame(writer, message), timeout=self.timeout_seconds)
            response = await asyncio.wait_for(read_frame(reader), timeout=self.timeout_seconds)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, CollectorRpcError) as error:
            raise ObservationError("Collector RPC unavailable") from error
        if response.get("ok") is not True:
            raise ObservationError("Collector RPC rejected request")
        return response

    @staticmethod
    def _counters(coverage: CoverageEnvelope) -> dict[str, Any]:
        counts = dict(coverage.event_counts)
        disk = counts.get("file_write", 0) + counts.get("file_open_write_intent", 0)
        external = counts.get("external_connect", 0)
        network = sum(value for key, value in counts.items() if key.endswith("connect"))
        return {
            "persistent_disk_writes": disk,
            "network_egress_total": network,
            "network_egress_allowed": max(0, network - external),
            "network_egress_violations": external,
            "request_body_logged": bool(counts.get("request_body_logged", 0)),
            "response_body_logged": bool(counts.get("response_body_logged", 0)),
        }

    async def observe(self, completion: Callable[[], Awaitable[dict[str, Any]]], request_digest: str) -> ObservedCompletion:
        reader, writer = await self._connect()
        try:
            request_id = uuid.uuid4().hex
            await self._request(reader, writer, {"operation": "begin", "request_id": request_id, "request_digest": request_digest, "root_pid": os.getpid()})
            await self._request(reader, writer, {"operation": "heartbeat", "monotonic_time": 0.1})
            body = await completion()
            response_digest = response_commitment(body)
            result = await self._request(reader, writer, {"operation": "end", "response_digest": response_digest, "monotonic_time": 0.2})
            coverage = CoverageEnvelope.from_dict(result["coverage"])
            return ObservedCompletion(body, request_digest, response_digest, "linux-request-v1", not coverage.dropped_reasons, 0, self._counters(coverage), coverage)
        finally:
            writer.close()
            await writer.wait_closed()

    async def observe_completed(self, body: dict[str, Any], request_digest: str) -> ObservedCompletion:
        return await self.observe(lambda: _completed(body), request_digest)


async def _completed(body: dict[str, Any]) -> dict[str, Any]:
    return body
