from __future__ import annotations

import asyncio
import contextlib
import uuid
from typing import Any, Awaitable, Callable

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc import CollectorRpcError, read_frame, write_frame
from zro_attest.canonical import response_commitment


class UnixCollectorProvider:
    def __init__(self, socket_path: str, *, timeout_seconds: float = 5.0, worker_socket: str | None = None) -> None:
        if not socket_path or timeout_seconds <= 0:
            raise ValueError("invalid collector provider configuration")
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds
        if worker_socket is not None and (not worker_socket.startswith("/") or "\0" in worker_socket):
            raise ValueError("worker socket must be an absolute Unix socket path")
        self.worker_socket = worker_socket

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

    async def _heartbeat_loop(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, request_id: str, errors: list[BaseException], stop: asyncio.Event) -> None:
        interval = max(0.25, min(1.0, self.timeout_seconds / 2))
        try:
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=interval)
                    return
                except asyncio.TimeoutError:
                    if not stop.is_set():
                        await self._request(reader, writer, {"operation": "heartbeat", "request_id": request_id})
        except asyncio.CancelledError:
            raise
        except BaseException as error:
            errors.append(error)

    @staticmethod
    def _counters(coverage: CoverageEnvelope) -> dict[str, Any]:
        counts = dict(coverage.event_counts)
        disk = (
            counts.get("file_write_attempt", counts.get("file_write", 0))
            + counts.get("file_open_write_intent", 0)
            + counts.get("file_rename", 0)
            + counts.get("file_unlink", 0)
        )
        external = counts.get("external_connect", 0)
        network = counts.get("network_connect", 0) + counts.get("network_send_attempt", 0)
        return {
            "persistent_disk_writes": disk,
            "network_egress_total": network,
            "network_egress_allowed": max(0, network - external),
            "network_egress_violations": external,
            "request_body_logged": bool(counts.get("request_body_logged", 0) or counts.get("sensitive_log_marker", 0)),
            "response_body_logged": bool(counts.get("response_body_logged", 0)),
        }

    async def observe(self, completion: Callable[[], Awaitable[dict[str, Any]]], request_digest: str) -> ObservedCompletion:
        reader, writer = await self._connect()
        heartbeat_task: asyncio.Task[None] | None = None
        heartbeat_stop = asyncio.Event()
        try:
            request_id = uuid.uuid4().hex
            begin = {"operation": "begin", "request_id": request_id, "request_digest": request_digest, "scope": "linux-request-v1"}
            if self.worker_socket is not None:
                begin["worker_socket"] = self.worker_socket
            await self._request(reader, writer, begin)
            await self._request(reader, writer, {"operation": "heartbeat", "request_id": request_id})
            heartbeat_errors: list[BaseException] = []
            heartbeat_task = asyncio.create_task(self._heartbeat_loop(reader, writer, request_id, heartbeat_errors, heartbeat_stop))
            body = await completion()
            heartbeat_stop.set()
            await heartbeat_task
            if heartbeat_errors:
                raise ObservationError("Collector heartbeat failed") from heartbeat_errors[0]
            response_digest = response_commitment(body)
            result = await self._request(reader, writer, {"operation": "end", "request_id": request_id, "response_digest": response_digest})
            coverage = CoverageEnvelope.from_dict(result["coverage"])
            complete = not coverage.dropped_reasons and coverage.dropped_events == 0 and coverage.sequence_gap_count == 0 and coverage.overflow_count == 0
            return ObservedCompletion(body, request_digest, response_digest, "linux-request-v1", complete, coverage.dropped_events, self._counters(coverage), coverage)
        finally:
            if heartbeat_task is not None and not heartbeat_task.done():
                heartbeat_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await heartbeat_task
            writer.close()
            await writer.wait_closed()

    async def observe_completed(self, body: dict[str, Any], request_digest: str) -> ObservedCompletion:
        return await self.observe(lambda: _completed(body), request_digest)


async def _completed(body: dict[str, Any]) -> dict[str, Any]:
    return body
