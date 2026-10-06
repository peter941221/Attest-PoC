from __future__ import annotations

import asyncio
from typing import Any, Awaitable

import httpx
from fastapi import Request

from zro_attest.canonical import decode_json_object


async def read_request(request: Request, *, timeout: float = 10.0) -> dict[str, Any]:
    data = bytearray()
    async with asyncio.timeout(timeout):
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data) > 2 * 1024 * 1024:
                raise ValueError("Request exceeds capacity")
    return decode_json_object(bytes(data))


async def fetch_json(client: httpx.AsyncClient, method: str, url: str, *, limit: int = 2 * 1024 * 1024, **options: Any) -> tuple[int, httpx.Headers, dict[str, Any]]:
    async with client.stream(method, url, **options) as response:
        data = bytearray()
        async for chunk in response.aiter_bytes():
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError("Upstream JSON exceeds capacity")
        if response.status_code != 200:
            return response.status_code, response.headers, {}
        return response.status_code, response.headers, decode_json_object(bytes(data), limit=limit)


async def run_until_disconnect(request: Request, operation: Awaitable[Any], *, timeout: float = 300.0) -> Any:
    task = asyncio.create_task(operation)
    try:
        async with asyncio.timeout(timeout):
            while not task.done():
                if await request.is_disconnected():
                    raise asyncio.CancelledError()
                await asyncio.wait({task}, timeout=0.1)
            return await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
