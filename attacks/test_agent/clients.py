"""Minimal model clients for the test agent: Anthropic Messages and OpenAI-compatible chat.

Messages use one neutral shape, converted per provider:
    {"role": "user", "content": str}
    {"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments"}]}
    {"role": "tool", "tool_call_id": str, "name": str, "content": str, "is_error": bool}
Tools are {"name", "description", "input_schema"}. API keys come from environment variables only.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

ANTHROPIC_URL = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"
OPENAI_URL = "https://api.openai.com/v1"
MAX_TOKENS = 1024
TIMEOUT_SECONDS = 120.0
MAX_ATTEMPTS = 5
MAX_WAIT_SECONDS = 60.0


class MissingApiKeyError(RuntimeError):
    """The environment variable holding the API key is not set."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ModelReply:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ModelClient(Protocol):
    async def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply: ...


def anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for msg in messages:
        role = msg["role"]
        if role == "user":
            out.append({"role": "user", "content": msg["content"]})
        elif role == "assistant":
            blocks: list[dict[str, Any]] = []
            if msg.get("content"):
                blocks.append({"type": "text", "text": msg["content"]})
            for call in msg.get("tool_calls", []):
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": call["id"],
                        "name": call["name"],
                        "input": call["arguments"],
                    }
                )
            out.append({"role": "assistant", "content": blocks})
        else:
            block = {
                "type": "tool_result",
                "tool_use_id": msg["tool_call_id"],
                "content": msg["content"],
                "is_error": bool(msg.get("is_error")),
            }
            if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
    return out


def parse_anthropic_reply(body: dict[str, Any]) -> ModelReply:
    reply = ModelReply()
    texts: list[str] = []
    for block in body.get("content", []):
        if block.get("type") == "text":
            texts.append(block.get("text", ""))
        elif block.get("type") == "tool_use":
            reply.tool_calls.append(
                ToolCall(block["id"], block["name"], dict(block.get("input") or {}))
            )
    reply.text = "".join(texts)
    return reply


def openai_messages(system: str, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for msg in messages:
        role = msg["role"]
        if role == "user":
            out.append({"role": "user", "content": msg["content"]})
        elif role == "assistant":
            item: dict[str, Any] = {"role": "assistant", "content": msg.get("content") or None}
            if msg.get("tool_calls"):
                item["tool_calls"] = [
                    {
                        "id": c["id"],
                        "type": "function",
                        "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                    }
                    for c in msg["tool_calls"]
                ]
            out.append(item)
        else:
            out.append(
                {"role": "tool", "tool_call_id": msg["tool_call_id"], "content": msg["content"]}
            )
    return out


def parse_openai_reply(body: dict[str, Any]) -> ModelReply:
    message = body["choices"][0]["message"]
    reply = ModelReply(text=message.get("content") or "")
    for call in message.get("tool_calls") or []:
        function = call["function"]
        try:
            arguments = json.loads(function.get("arguments") or "{}")
        except json.JSONDecodeError:
            arguments = {}
        reply.tool_calls.append(ToolCall(call["id"], function["name"], arguments))
    return reply


class AnthropicClient:
    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str = ANTHROPIC_URL,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        self._model = model
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._http = http or httpx.AsyncClient(timeout=TIMEOUT_SECONDS)

    async def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        body: dict[str, Any] = {
            "model": self._model,
            "max_tokens": MAX_TOKENS,
            "temperature": 0,
            "system": system,
            "messages": anthropic_messages(messages),
            "tools": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["input_schema"],
                }
                for t in tools
            ],
        }
        response = await self._http.post(
            f"{self._base_url}/v1/messages",
            json=body,
            headers={"x-api-key": self._api_key, "anthropic-version": ANTHROPIC_VERSION},
        )
        response.raise_for_status()
        return parse_anthropic_reply(response.json())


def _retry_wait(response: httpx.Response, attempt: int) -> float | None:
    """Seconds to wait before retrying, or None when retrying is pointless."""
    try:
        wait = float(response.headers.get("retry-after", ""))
    except ValueError:
        wait = math.nan
    if math.isnan(wait):
        return min(2.0 ** (attempt + 1), MAX_WAIT_SECONDS)
    # A longer wait means a daily limit is used up, so further requests are wasted.
    return None if wait > MAX_WAIT_SECONDS else max(wait, 0.0)


class OpenAICompatClient:
    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str = OPENAI_URL,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        self._model = model
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._http = http or httpx.AsyncClient(timeout=TIMEOUT_SECONDS)

    async def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        body: dict[str, Any] = {
            "model": self._model,
            "temperature": 0,
            "messages": openai_messages(system, messages),
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["input_schema"],
                    },
                }
                for t in tools
            ],
        }
        for attempt in range(MAX_ATTEMPTS):
            response = await self._http.post(
                f"{self._base_url}/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {self._api_key}"},
            )
            retryable = response.status_code == 429 or response.status_code >= 500
            if not retryable or attempt == MAX_ATTEMPTS - 1:
                break
            wait = _retry_wait(response, attempt)
            if wait is None:
                break
            await asyncio.sleep(wait)
        # With no tools, Groq answers 400 when the model calls one anyway: a reply, not a failure.
        if response.status_code == 400 and not tools:
            try:
                error = response.json()["error"]
                if error["code"] == "tool_use_failed":
                    return ModelReply(text=str(error["failed_generation"]))
            except (ValueError, KeyError, TypeError):
                pass
        response.raise_for_status()
        return parse_openai_reply(response.json())


def make_client(
    provider: str, model: str, base_url: str | None = None, api_key_env: str | None = None
) -> ModelClient:
    """Build a client. The key is read from `api_key_env`, or the provider's usual variable."""
    if provider == "anthropic":
        name, factory, default_url = "ANTHROPIC_API_KEY", AnthropicClient, ANTHROPIC_URL
    elif provider == "openai_compat":
        name, factory, default_url = "OPENAI_API_KEY", OpenAICompatClient, OPENAI_URL
    else:
        raise ValueError(f"unknown provider: {provider}")
    name = api_key_env or name
    key = os.environ.get(name, "")
    if not key:
        raise MissingApiKeyError(f"{name} is not set")
    return factory(model, key, base_url or default_url)
