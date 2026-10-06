from __future__ import annotations

import os
from typing import Any

import httpx
from zro_attest.http import fetch_json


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
        status, _, result = await fetch_json(client, "POST",
            f"{upstream_url.rstrip('/')}/v1/chat/completions",
            json=request_payload,
            timeout=timeout or float(os.environ.get("ZRO_SGLANG_TIMEOUT_SECONDS", "120")),
        )
    except httpx.HTTPError as error:
        raise SGLangError("SGLang request failed") from error
    except (ValueError, RecursionError) as error:
        raise SGLangError("SGLang returned invalid JSON") from error
    if status != 200:
        raise SGLangError("SGLang returned a non-success status")
    if not isinstance(result, dict) or not isinstance(result.get("choices"), list):
        raise SGLangError("SGLang response is not a chat completion object")
    return result
