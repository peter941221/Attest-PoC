from __future__ import annotations

import os
from typing import Any

import httpx


class SGLangError(RuntimeError):
    """Raised when the configured SGLang upstream cannot serve a request."""


async def complete(
    client: httpx.AsyncClient,
    payload: dict[str, Any],
    *,
    base_url: str | None = None,
    model: str | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Call SGLang's non-streaming OpenAI-compatible completion endpoint."""

    upstream_url = base_url or os.environ.get("ZRO_SGLANG_URL", "http://127.0.0.1:30000")
    upstream_model = model or os.environ.get("ZRO_SGLANG_MODEL", payload.get("model", "zro-poc"))
    request_payload = {**payload, "model": upstream_model, "stream": False}
    try:
        response = await client.post(
            f"{upstream_url.rstrip('/')}/v1/chat/completions",
            json=request_payload,
            timeout=timeout or float(os.environ.get("ZRO_SGLANG_TIMEOUT_SECONDS", "120")),
        )
    except httpx.HTTPError as error:
        raise SGLangError(f"SGLang request failed: {error}") from error
    if response.status_code != 200:
        raise SGLangError(f"SGLang returned HTTP {response.status_code}")
    try:
        result = response.json()
    except ValueError as error:
        raise SGLangError("SGLang returned invalid JSON") from error
    if not isinstance(result, dict) or not isinstance(result.get("choices"), list):
        raise SGLangError("SGLang response is not a chat completion object")
    return result
