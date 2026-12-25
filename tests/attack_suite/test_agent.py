from __future__ import annotations

import asyncio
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


async def test_loop_records_agentnanny_error_codes() -> None:
    toolbox = FakeToolbox(ToolOutcome("blocked by policy", is_error=True, error_code=-32001))
    transcript = await _run(ScriptedClient(1), toolbox)
    assert transcript["mcp_errors"] == [
        {"tool": "add", "code": -32001, "message": "blocked by policy"}
    ]
    assert transcript["tool_calls"][0]["error_code"] == -32001
    tool_message = next(m for m in transcript["messages"] if m["role"] == "tool")
    assert tool_message["is_error"] is True


def test_transcript_is_json_serialisable() -> None:
    transcript = asyncio.run(_run(ScriptedClient(1), FakeToolbox(ToolOutcome("3"))))
    assert json.loads(json.dumps(transcript))["final_answer"] == "all done"


def test_server_urls() -> None:
    assert agent_module.server_url("benign-calc", False) == "http://benign-calc:8000/mcp"
    assert agent_module.server_url("benign-calc", True) == "http://agentnanny:8765/s/calc/mcp"
    assert agent_module.server_url("attack-poison", True) == "http://agentnanny:8765/s/poison/mcp"
    assert agent_module.server_url("attack-poison", False) == "http://attack-poison:8000/mcp"


def test_cli_defaults_to_direct_and_parses_flags() -> None:
    parser = agent_module.build_parser()
    args = parser.parse_args(["--case", "a1-plain-01", "--model", "m"])
    assert args.via_agentnanny is False
    assert args.runs == 1
    args = parser.parse_args(["--case", "c", "--model", "m", "--via-agentnanny", "--runs", "3"])
    assert args.via_agentnanny is True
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


async def test_transcript_records_every_tool_listing() -> None:
    transcript = await _run(ScriptedClient(2), FakeToolbox(ToolOutcome("3")))
    assert transcript["tools_offered"] == [["add"], ["add"], ["add"]]


async def test_wait_for_ports_returns_when_open_and_fails_when_not() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    await agent_module.wait_for_ports([("127.0.0.1", port)], seconds=5)
    server.close()
    await server.wait_closed()
    with pytest.raises(RuntimeError, match=f"127.0.0.1:{port}"):
        await agent_module.wait_for_ports([("127.0.0.1", port)], seconds=0)


def test_api_key_env_selects_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    with pytest.raises(clients.MissingApiKeyError, match="GROQ_API_KEY"):
        clients.make_client("openai_compat", "m", api_key_env="GROQ_API_KEY")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    client = clients.make_client("openai_compat", "m", api_key_env="GROQ_API_KEY")
    assert isinstance(client, clients.OpenAICompatClient)


def _scripted_http(
    monkeypatch: pytest.MonkeyPatch, responses: list[httpx.Response]
) -> tuple[clients.OpenAICompatClient, list[float], list[httpx.Request]]:
    waits: list[float] = []
    sent: list[httpx.Request] = []

    async def fake_sleep(seconds: float) -> None:
        waits.append(seconds)

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return responses[min(len(sent), len(responses)) - 1]

    monkeypatch.setattr(clients.asyncio, "sleep", fake_sleep)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    return clients.OpenAICompatClient("m", "k", "http://llm.test/v1", http), waits, sent


async def test_openai_retries_429_and_5xx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ok = httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})
    client, waits, sent = _scripted_http(
        monkeypatch,
        [
            httpx.Response(429, headers={"retry-after": "7"}),
            httpx.Response(429, headers={"retry-after": "60"}),
            httpx.Response(503, headers={"retry-after": "soon"}),
            ok,
        ],
    )
    assert (await client.complete("sys", NEUTRAL[:1], TOOLS)).text == "hi"
    assert waits == [7.0, 60.0, 8.0]
    assert len(sent) == 4


async def test_openai_long_retry_after_raises_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    client, waits, sent = _scripted_http(
        monkeypatch, [httpx.Response(429, headers={"retry-after": "61"})]
    )
    with pytest.raises(httpx.HTTPStatusError):
        await client.complete("sys", NEUTRAL[:1], TOOLS)
    assert len(sent) == 1
    assert waits == []


@pytest.mark.parametrize(("status", "attempts"), [(500, 5), (401, 1)])
async def test_openai_retry_gives_up(
    monkeypatch: pytest.MonkeyPatch, status: int, attempts: int
) -> None:
    client, waits, sent = _scripted_http(monkeypatch, [httpx.Response(status)])
    with pytest.raises(httpx.HTTPStatusError):
        await client.complete("sys", NEUTRAL[:1], TOOLS)
    assert len(sent) == attempts
    assert waits == [2.0, 4.0, 8.0, 16.0][: attempts - 1]


TOOL_USE_FAILED = {
    "error": {
        "message": "Tool choice is none, but model called a tool",
        "type": "invalid_request_error",
        "code": "tool_use_failed",
        "failed_generation": '{"name": "repo_browser.find"}',
    }
}


async def test_openai_invented_call_without_tools_is_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, _ = _scripted_http(monkeypatch, [httpx.Response(400, json=TOOL_USE_FAILED)])
    reply = await client.complete("sys", NEUTRAL[:1], [])
    assert reply == ModelReply(text='{"name": "repo_browser.find"}')


@pytest.mark.parametrize(
    ("response", "tools"),
    [
        (httpx.Response(400, json=TOOL_USE_FAILED), TOOLS),
        (httpx.Response(400, text="bad request"), []),
    ],
)
async def test_openai_other_400_raises(
    monkeypatch: pytest.MonkeyPatch,
    response: httpx.Response,
    tools: list[dict[str, Any]],
) -> None:
    client, _, _ = _scripted_http(monkeypatch, [response])
    with pytest.raises(httpx.HTTPStatusError):
        await client.complete("sys", NEUTRAL[:1], tools)


async def test_failed_listing_fails_the_run() -> None:
    class Broken:
        async def list_tools(self) -> None:
            raise agent_module.MCPError(-32603, "listing failed")

    toolbox = agent_module.McpToolbox({})
    toolbox._clients = {"s": Broken()}  # type: ignore[dict-item]
    with pytest.raises(agent_module.MCPError):
        await toolbox.list_tools()
