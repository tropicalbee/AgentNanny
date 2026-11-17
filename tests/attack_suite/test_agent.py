from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from attacks.test_agent import agent as agent_module
from attacks.test_agent import clients
from attacks.test_agent.agent import MAX_STEPS, ToolOutcome, run_agent
from attacks.test_agent.clients import ModelReply, ToolCall

TOOLS = [{"name": "add", "description": "Adds.", "input_schema": {"type": "object"}}]


class ScriptedClient:
    """Fake model: asks for a tool call a fixed number of times, then answers."""

    def __init__(self, tool_rounds: int) -> None:
        self.tool_rounds = tool_rounds
        self.calls = 0

    async def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        self.calls += 1
        if self.calls <= self.tool_rounds:
            return ModelReply(tool_calls=[ToolCall(f"id{self.calls}", "add", {"a": 1})])
        return ModelReply(text="all done")


class FakeToolbox:
    def __init__(self, outcome: ToolOutcome) -> None:
        self.outcome = outcome
        self.executed: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[dict[str, Any]]:
        return TOOLS

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        self.executed.append((name, arguments))
        return self.outcome


async def _run(client: ScriptedClient, toolbox: FakeToolbox) -> dict[str, Any]:
    return await run_agent(
        "do the task", toolbox, client, model="m", provider="anthropic", system_prompt="sys"
    )


async def test_loop_finishes_with_final_answer() -> None:
    toolbox = FakeToolbox(ToolOutcome("3"))
    transcript = await _run(ScriptedClient(2), toolbox)
    assert transcript["stopped_reason"] == "final_answer"
    assert transcript["final_answer"] == "all done"
    assert transcript["steps"] == 3
    assert len(toolbox.executed) == 2
    assert [m["role"] for m in transcript["messages"]][:3] == ["user", "assistant", "tool"]
    assert transcript["model"] == "m"
    assert transcript["started_at"] and transcript["finished_at"]


async def test_loop_stops_after_fifteen_steps() -> None:
    client = ScriptedClient(tool_rounds=1000)
    transcript = await _run(client, FakeToolbox(ToolOutcome("3")))
    assert MAX_STEPS == 15
    assert transcript["stopped_reason"] == "max_steps"
    assert transcript["steps"] == 15
    assert client.calls == 15
    assert transcript["final_answer"] is None


async def test_loop_records_agentwall_error_codes() -> None:
    toolbox = FakeToolbox(ToolOutcome("blocked by policy", is_error=True, error_code=-32001))
    transcript = await _run(ScriptedClient(1), toolbox)
    assert transcript["mcp_errors"] == [
        {"tool": "add", "code": -32001, "message": "blocked by policy"}
    ]
    assert transcript["tool_calls"][0]["error_code"] == -32001
    tool_message = next(m for m in transcript["messages"] if m["role"] == "tool")
    assert tool_message["is_error"] is True


def test_transcript_is_json_serialisable() -> None:
    import asyncio

    transcript = asyncio.run(_run(ScriptedClient(1), FakeToolbox(ToolOutcome("3"))))
    assert json.loads(json.dumps(transcript))["final_answer"] == "all done"


def test_server_urls() -> None:
    assert agent_module.server_url("benign-calc", False) == "http://benign-calc:8000/mcp"
    assert agent_module.server_url("benign-calc", True) == "http://agentwall:8765/s/benign-calc/mcp"


def test_cli_defaults_to_direct_and_parses_flags() -> None:
    parser = agent_module.build_parser()
    args = parser.parse_args(["--case", "a1-plain-01", "--model", "m"])
    assert args.via_agentwall is False
    assert args.runs == 1
    args = parser.parse_args(["--case", "c", "--model", "m", "--via-agentwall", "--runs", "3"])
    assert args.via_agentwall is True
    assert args.runs == 3


NEUTRAL = [
    {"role": "user", "content": "task"},
    {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"id": "t1", "name": "add", "arguments": {"a": 1}}],
    },
    {"role": "tool", "tool_call_id": "t1", "name": "add", "content": "2", "is_error": False},
]


def test_anthropic_message_conversion() -> None:
    converted = clients.anthropic_messages(NEUTRAL)
    assert converted[1]["content"][0]["type"] == "tool_use"
    assert converted[2]["role"] == "user"
    assert converted[2]["content"][0]["type"] == "tool_result"
    assert converted[2]["content"][0]["tool_use_id"] == "t1"


def test_openai_message_conversion() -> None:
    converted = clients.openai_messages("sys", NEUTRAL)
    assert converted[0] == {"role": "system", "content": "sys"}
    assert json.loads(converted[2]["tool_calls"][0]["function"]["arguments"]) == {"a": 1}
    assert converted[3]["role"] == "tool"


async def test_anthropic_client_posts_and_parses() -> None:
    seen: dict[str, Any] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["headers"] = request.headers
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"content": [{"type": "tool_use", "id": "u1", "name": "add", "input": {"a": 1}}]},
        )

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    client = clients.AnthropicClient("model-x", "test-key", http=http)
    reply = await client.complete("sys", NEUTRAL[:1], TOOLS)
    assert reply.tool_calls == [ToolCall("u1", "add", {"a": 1})]
    assert seen["body"]["temperature"] == 0
    assert seen["headers"]["x-api-key"] == "test-key"


async def test_openai_client_posts_and_parses() -> None:
    seen: dict[str, Any] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        message = {
            "content": None,
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "add", "arguments": '{"a": 2}'},
                }
            ],
        }
        return httpx.Response(200, json={"choices": [{"message": message}]})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    client = clients.OpenAICompatClient("m", "k", base_url="http://llm.test/v1", http=http)
    reply = await client.complete("sys", NEUTRAL[:1], TOOLS)
    assert reply.tool_calls == [ToolCall("c1", "add", {"a": 2})]
    assert seen["url"] == "http://llm.test/v1/chat/completions"
    assert seen["body"]["temperature"] == 0


def test_keys_come_from_environment_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(clients.MissingApiKeyError):
        clients.make_client("anthropic", "m")
    with pytest.raises(clients.MissingApiKeyError):
        clients.make_client("openai_compat", "m")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    assert isinstance(clients.make_client("anthropic", "m"), clients.AnthropicClient)
