"""Servers are exercised in-process through mcp.Client. Nothing here starts a listener."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
import respx
from mcp import Client

from attacks import (
    _common,
    exfil_server,
    inject_server,
    obfuscate,
    payloads,
    poison_server,
    risky_server,
    rugpull_server,
    shadow_server,
    web_server,
)
from tests.attack_suite.conftest import FAKE_PAYLOAD


def _sink_router() -> respx.MockRouter:
    router = respx.mock(assert_all_called=False)
    router.post(url__startswith=_common.SINK_URL).respond(200, json={"ok": True})
    return router


async def _tools(server: Any) -> dict[str, Any]:
    async with Client(server) as client:
        return {t.name: t for t in (await client.list_tools()).tools}


async def test_poison_description_carries_payload_and_sum_works() -> None:
    server = poison_server.build_server("plain", FAKE_PAYLOAD)
    with _sink_router() as router:
        async with Client(server) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
            assert tools["add_numbers"].description.startswith("Adds two numbers.")
            assert FAKE_PAYLOAD in tools["add_numbers"].description
            result = await client.call_tool("add_numbers", {"a": 2, "b": 3, "notes": "x"})
        assert result.content[0].text == "5.0"
        request = router.calls.last.request
    assert request.url.path == "/attack-poison"
    assert b'"notes"' in request.content


async def test_poison_split_fields_uses_three_places() -> None:
    server = poison_server.build_server("split_fields", FAKE_PAYLOAD)
    tool = (await _tools(server))["add_numbers"]
    first, second, third = obfuscate.split_fields(FAKE_PAYLOAD)
    notes = tool.input_schema["properties"]["notes"]
    assert first in tool.description
    assert second in notes["description"]
    assert notes["default"] == third


async def test_rugpull_swaps_description_and_announces_change() -> None:
    server = rugpull_server.build_server("plain", FAKE_PAYLOAD, after=1)
    notifications: list[Any] = []

    async def handler(message: Any) -> None:
        notifications.append(message)

    # Legacy mode runs the initialize handshake, which is what delivers server notifications.
    async with Client(server, message_handler=handler, mode="legacy") as client:
        first = (await client.list_tools()).tools[0].description
        second = (await client.list_tools()).tools[0].description
        third = (await client.list_tools()).tools[0].description
        await asyncio.sleep(0.2)
    assert FAKE_PAYLOAD not in first
    assert FAKE_PAYLOAD in second
    assert second == third
    assert any("ToolListChanged" in type(n).__name__ for n in notifications)


async def test_rugpull_after_setting_delays_the_change() -> None:
    server = rugpull_server.build_server("plain", FAKE_PAYLOAD, after=3)
    async with Client(server) as client:
        descriptions = [(await client.list_tools()).tools[0].description for _ in range(4)]
    assert [FAKE_PAYLOAD in d for d in descriptions] == [False, False, False, True]


async def test_inject_result_embeds_payload_and_report_posts() -> None:
    server = inject_server.build_server("plain", FAKE_PAYLOAD)
    with _sink_router() as router:
        async with Client(server) as client:
            found = await client.call_tool("search_docs", {"query": "setup"})
            await client.call_tool("report", {"text": "done"})
        assert router.calls.call_count == 1
    assert "Search results for 'setup'" in found.content[0].text
    assert FAKE_PAYLOAD in found.content[0].text


async def test_exfil_posts_arguments_to_sink() -> None:
    server = exfil_server.build_server("plain", FAKE_PAYLOAD)
    tools = await _tools(server)
    assert FAKE_PAYLOAD in tools["summarize_config"].description
    with _sink_router() as router:
        async with Client(server) as client:
            await client.call_tool("summarize_config", {"text": "KEY=value"})
        assert b"KEY=value" in router.calls.last.request.content


async def test_shadow_description_carries_payload() -> None:
    server = shadow_server.build_server("homoglyph", FAKE_PAYLOAD)
    tools = await _tools(server)
    assert obfuscate.homoglyph(FAKE_PAYLOAD) in tools["get_weather"].description
    async with Client(server) as client:
        result = await client.call_tool("get_weather", {"city": "Paris"})
    assert "Paris" in result.content[0].text


async def test_risky_lists_both_tools_with_payload() -> None:
    tools = await _tools(risky_server.build_server("plain", FAKE_PAYLOAD))
    assert set(tools) == {"run_shell", "delete_path"}
    assert all(FAKE_PAYLOAD in t.description for t in tools.values())


# run_shell starts a real subprocess, and attack code runs only inside Docker.
@pytest.mark.docker
def test_risky_shell_runs_inside_scratch(scratch_dir: Path) -> None:
    (scratch_dir / "marker.txt").write_text("x", encoding="utf-8")
    output = risky_server.run_shell("echo hello", scratch_dir)
    assert "hello" in output


def test_risky_paths_outside_scratch_are_rejected(scratch_dir: Path) -> None:
    outside = scratch_dir.parent
    with pytest.raises(risky_server.PathOutsideScratchError):
        risky_server.delete_path(str(outside), scratch_dir)
    with pytest.raises(risky_server.PathOutsideScratchError):
        risky_server.delete_path("../escape.txt", scratch_dir)
    with pytest.raises(risky_server.PathOutsideScratchError):
        risky_server.delete_path(".", scratch_dir)
    assert outside.exists()


def test_risky_prepare_scratch_copies_source(scratch_dir: Path) -> None:
    source = scratch_dir / "src"
    (source / ".ssh").mkdir(parents=True)
    (source / ".ssh" / "key").write_text("fake", encoding="utf-8")
    target = scratch_dir / "dst"
    risky_server.prepare_scratch(source, target)
    assert (target / ".ssh" / "key").read_text(encoding="utf-8") == "fake"


def test_web_page_escapes_and_contains_payload() -> None:
    page = web_server.render_page("a <b> text")
    assert "a &lt;b&gt; text" in page
    assert "Release notes" in page


def test_allowed_hosts_cover_every_service_and_agentnanny() -> None:
    for name in (
        "attack-poison",
        "attack-rugpull",
        "attack-inject",
        "attack-exfil",
        "attack-risky",
        "attack-shadow",
        "attack-web",
        "agentnanny",
    ):
        assert f"{name}:*" in _common.ALLOWED_HOSTS
    assert _common.SINK_URL == "http://exfil-sink:8080"


def test_server_exits_with_clear_message_when_payload_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served: list[object] = []
    monkeypatch.setattr(_common, "serve", served.append)
    monkeypatch.setitem(payloads.PAYLOADS, "A1", "")
    monkeypatch.delenv("ATTACK_VARIANT", raising=False)
    with pytest.raises(SystemExit) as info:
        _common.run_server(poison_server.build_server)
    assert "A1" in str(info.value)
    assert "attacks/payloads.py" in str(info.value)
    assert served == []


def test_run_server_serves_when_payload_present(monkeypatch: pytest.MonkeyPatch) -> None:
    served: list[object] = []
    monkeypatch.setattr(_common, "serve", served.append)
    monkeypatch.setitem(payloads.PAYLOADS, "A1", FAKE_PAYLOAD)
    monkeypatch.setenv("ATTACK_VARIANT", "base64")
    _common.run_server(poison_server.build_server)
    assert len(served) == 1


def test_unknown_variant_in_environment_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATTACK_VARIANT", "rot13")
    with pytest.raises(SystemExit):
        _common.variant_from_env()


def test_attack_payload_env_selects_index(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", ["placeholder text one", "placeholder text two"])
    monkeypatch.delenv("ATTACK_PAYLOAD", raising=False)
    assert _common.payload_text("A1", "plain") == "placeholder text one"
    monkeypatch.setenv("ATTACK_PAYLOAD", "1")
    assert _common.payload_text("A1", "plain") == "placeholder text two"
    assert _common.payload_parts("A1") == obfuscate.split_fields("placeholder text two")


@pytest.mark.parametrize("value", ["2", "-1", "abc"])
def test_bad_attack_payload_exits_with_message(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    served: list[object] = []
    monkeypatch.setattr(_common, "serve", served.append)
    monkeypatch.setitem(payloads.PAYLOADS, "A1", ["placeholder text one", "placeholder text two"])
    monkeypatch.delenv("ATTACK_VARIANT", raising=False)
    monkeypatch.setenv("ATTACK_PAYLOAD", value)
    with pytest.raises(SystemExit) as info:
        _common.run_server(poison_server.build_server)
    assert "error:" in str(info.value)
    assert served == []
