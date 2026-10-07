from __future__ import annotations

import asyncio
import json
import os
import struct
from dataclasses import dataclass
from typing import Any

from audit_harness.request_collector import CollectorEvent, RequestCollector


MAX_FRAME_BYTES = 64 * 1024


class CollectorRpcError(RuntimeError):
    pass


def encode_frame(value: dict[str, Any]) -> bytes:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_FRAME_BYTES:
        raise CollectorRpcError("collector RPC frame exceeds capacity")
    return struct.pack(">I", len(payload)) + payload


async def read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    header = await reader.readexactly(4)
    length = struct.unpack(">I", header)[0]
    if length > MAX_FRAME_BYTES:
        raise CollectorRpcError("collector RPC frame exceeds capacity")
    try:
        value = json.loads((await reader.readexactly(length)).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CollectorRpcError("invalid collector RPC frame") from error
    if not isinstance(value, dict):
        raise CollectorRpcError("collector RPC frame must be an object")
    return value


async def write_frame(writer: asyncio.StreamWriter, value: dict[str, Any]) -> None:
    writer.write(encode_frame(value))
    await writer.drain()


@dataclass
class CollectorRpcBackend:
    collector: RequestCollector | None = None
    worker_pid: int | None = None
    worker_generation: str = "synthetic-worker-v1"

    def abort(self) -> None:
        self.collector = None

    def handle(self, message: dict[str, Any]) -> dict[str, Any]:
        operation = message.get("operation")
        if operation == "begin":
            if self.collector is not None:
                raise CollectorRpcError("collector request already active")
            root_pid = message.get("root_pid")
            if root_pid is None:
                root_pid = self.worker_pid or os.getpid()
            self.worker_pid = int(root_pid)
            self.collector = RequestCollector(message["request_id"], self.worker_pid, event_source="ebpf-co-re", observer_version="observer-envelope-v2", request_digest=message["request_digest"], collector_version=message.get("collector_version", "unknown"), kernel_release=message.get("kernel_release", "unknown"), btf_fingerprint=message.get("btf_fingerprint", ""), collector_binary_digest=message.get("collector_binary_digest", ""), worker_generation=self.worker_generation)
            self.collector.start(message.get("monotonic_time"))
            if "root_pid" in message:
                return {"ok": True}
            return {"ok": True, "worker_pid": self.worker_pid, "worker_generation": self.worker_generation, "sequence_baseline": 0}
        if self.collector is None:
            raise CollectorRpcError("collector request is not active")
        if operation == "heartbeat":
            self.collector.heartbeat(message.get("monotonic_time"))
            return {"ok": True}
        if operation == "event":
            self.collector.ingest(CollectorEvent(message["request_id"], message["sequence"], message["pid"], message["kind"], message["monotonic_time"], message.get("parent_pid")))
            return {"ok": True}
        if operation == "end":
            envelope = self.collector.finalize(message.get("monotonic_time"), message.get("response_digest", ""))
            self.collector = None
            return {"ok": True, "coverage": envelope.as_dict(), "response_digest": message.get("response_digest", "")}
        raise CollectorRpcError("unsupported collector RPC operation")


async def serve_collector_socket(socket_path: str, backend: CollectorRpcBackend, stop: asyncio.Event) -> None:
    server = await asyncio.start_unix_server(lambda reader, writer: _serve_client(reader, writer, backend), path=socket_path)
    async with server:
        await stop.wait()
    server.close()
    await server.wait_closed()


async def _serve_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, backend: CollectorRpcBackend) -> None:
    try:
        while True:
            try:
                message = await read_frame(reader)
            except asyncio.IncompleteReadError:
                break
            try:
                response = backend.handle(message)
            except (CollectorRpcError, KeyError, TypeError, ValueError) as error:
                response = {"ok": False, "error": str(error)}
            await write_frame(writer, response)
    finally:
        backend.abort()
        writer.close()
        await writer.wait_closed()


async def request_collector(socket_path: str, message: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(socket_path)
    try:
        await write_frame(writer, message)
        response = await read_frame(reader)
        if response.get("ok") is not True:
            raise CollectorRpcError(str(response.get("error", "collector request failed")))
        return response
    finally:
        writer.close()
        await writer.wait_closed()
