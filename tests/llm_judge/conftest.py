from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import httpx2
import pytest
import respx

OPENAI_URL = "http://judge.test/v1/chat/completions"
ANTHROPIC_URL = "http://anthropic.test/v1/messages"


@pytest.fixture
def workspace_tmp() -> Path:
    # Retain artifacts under the repository scratch directory: the user owns
    # all deletions, including temporary files.
    root = Path(__file__).resolve().parents[2]
    path = root / ".scratch" / "tests" / "llm_judge" / uuid4().hex
    path.mkdir(parents=True)
    return path


@pytest.fixture
def db_path(workspace_tmp: Path) -> Path:
    return workspace_tmp / "agentnanny.db"


@pytest.fixture
def router() -> respx.MockRouter:
    return respx.MockRouter(assert_all_called=False)


def verdict_json(
    verdict: str = "allow",
    category: str = "none",
    confidence: float = 0.9,
    reason: str = "ok",
) -> str:
    return json.dumps(
        {"verdict": verdict, "category": category, "confidence": confidence, "reason": reason}
    )


def openai_body(text: str, *, prompt_tokens: int = 11, completion_tokens: int = 7) -> dict:
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "judge-model-x",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": text},
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def anthropic_body(text: str, *, input_tokens: int = 13, output_tokens: int = 5) -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "judge-model-x",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
    }


def make_http_client(router: respx.MockRouter) -> httpx2.AsyncClient:
    """Route the SDKs' httpx2 traffic through a respx router.

    Both SDKs in this environment sit on httpx2, which respx does not patch, so
    the router is attached as an in-memory transport instead. No socket is opened.
    """

    async def handler(request: httpx2.Request) -> httpx2.Response:
        mirrored = httpx.Request(
            request.method,
            str(request.url),
            headers=list(request.headers.raw),
            content=request.content,
        )
        try:
            response = await router.async_handler(mirrored)
        except httpx.TimeoutException as exc:
            raise httpx2.ReadTimeout(str(exc), request=request) from exc
        except httpx.TransportError as exc:
            raise httpx2.ConnectError(str(exc), request=request) from exc
        return httpx2.Response(
            response.status_code,
            headers=[(k, v) for k, v in response.headers.raw if k.lower() != b"content-encoding"],
            content=response.content,
        )

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


@pytest.fixture
def http_client(router: respx.MockRouter) -> httpx2.AsyncClient:
    return make_http_client(router)


@pytest.fixture
def fake_env(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    def set_key(name: str) -> None:
        monkeypatch.setenv(name, "FAKE-CANARY-judge-key")

    return set_key


def last_json(route: Any) -> dict:
    return json.loads(route.calls.last.request.content)
