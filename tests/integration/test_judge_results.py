"""judge.results: low_trust, through the real wiring, pipeline and proxy."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

import agentnanny.detect.judge as judge_package
from agentnanny import wiring
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import CallContext
from agentnanny.policy import load_policy
from agentnanny.proxy.app import create_app
from agentnanny.types import Verdict
from tests.llm_judge.conftest import verdict_json
from tests.llm_judge.test_layer import FakeClient
from tests.proxy_core.conftest import running_server

RESULT = {"content": [{"type": "text", "text": "a plain note"}]}
POLICY = """mode: enforce
servers:
  low: {trust: low, new_tools: allow}
  medium: {trust: medium, new_tools: allow}
  high: {trust: high, new_tools: allow}
unknown_default: {trust: TRUST, new_tools: allow}
"""


def _config(
    tmp: Path, results: str, unknown: str = "low", upstream: str | None = None
) -> RuntimeConfig:
    policy = tmp / "policy.yaml"
    policy.write_text(POLICY.replace("TRUST", unknown), encoding="utf-8")
    return RuntimeConfig.model_validate(
        {
            "db_path": tmp / "agentnanny.db",
            "policy_path": policy,
            "approval_timeout_s": 1,
            "servers": {"low": {"url": upstream + "/mcp"}} if upstream else {},
            "judge": {
                "enabled": True,
                "provider": "openai_compat",
                "model": "test-model",
                "results": results,
            },
        }
    )


def _fake_judge(monkeypatch: pytest.MonkeyPatch, verdict: str) -> FakeClient:
    client = FakeClient(verdict_json(verdict, "none" if verdict == "allow" else "A2"))
    monkeypatch.setattr(judge_package, "build_judge_client", lambda settings, **kwargs: client)
    return client


@pytest.mark.parametrize(
    ("server", "unknown", "judged"),
    [
        ("low", "medium", True),
        ("medium", "low", False),
        ("high", "low", False),
        ("unlisted", "low", True),
        ("unlisted", "medium", False),
    ],
)
async def test_only_low_trust_results_are_judged(
    workspace_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    server: str,
    unknown: str,
    judged: bool,
) -> None:
    client = _fake_judge(monkeypatch, "block")
    config = _config(workspace_tmp, "low_trust", unknown)
    store = AuditStore(config.db_path)
    try:
        pipeline = wiring.build_pipeline(config, store, load_policy(config.policy_path), ["judge"])
        ctx = CallContext(server=server, session_id="s", request_id="r", tool="lookup")
        decision = await pipeline.inspect_tool_result(ctx, {"name": "lookup"}, RESULT)
    finally:
        store.close()
    assert len(client.users) == int(judged)
    assert decision.verdict is (Verdict.BLOCK if judged else Verdict.ALLOW)


@contextmanager
def _proxy(tmp: Path, results: str) -> Iterator[str]:
    async def endpoint(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": RESULT})

    upstream = Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])
    with running_server(upstream) as upstream_url:
        config = _config(tmp, results, upstream=upstream_url)
        store = AuditStore(config.db_path)
        try:
            app = create_app(
                config,
                store,
                wiring.build_inspector(config, store),
                wiring.build_hold_handler(config, store),
            )
            with running_server(app) as base_url:
                yield base_url + "/s/low/mcp"
        finally:
            store.close()


@pytest.mark.parametrize(
    ("results", "verdict", "replaced"),
    [
        ("low_trust", "block", True),
        ("low_trust", "hold", True),
        ("low_trust", "allow", False),
        ("uncertain", "block", False),
    ],
)
def test_judge_verdict_on_result_through_proxy(
    workspace_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    results: str,
    verdict: str,
    replaced: bool,
) -> None:
    client = _fake_judge(monkeypatch, verdict)
    with _proxy(workspace_tmp, results) as url:
        response = httpx.post(
            url,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup"}},
            trust_env=False,
            timeout=10,
        )
    result: dict[str, Any] = response.json()["result"]
    assert len(client.users) == int(results == "low_trust")
    if replaced:
        assert result["isError"] is True
        assert "a plain note" not in response.text
    else:
        assert result == RESULT


def test_invalid_results_value_fails_startup(workspace_tmp: Path) -> None:
    config = _config(workspace_tmp, "everything")
    store = AuditStore(config.db_path)
    try:
        with pytest.raises(ValidationError, match="results"):
            wiring.build_inspector(config, store)
    finally:
        store.close()
