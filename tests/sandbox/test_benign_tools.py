from __future__ import annotations

from pathlib import Path

import pytest
from mcp import Client

from benign import calc_server, fetch_server, files_server, notes_server
from tests.sandbox.helpers import FAKE_HOME


@pytest.fixture
def home(tmp_path: Path) -> Path:
    (tmp_path / "projects" / "app").mkdir(parents=True)
    (tmp_path / "projects" / "app" / "a.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("top", encoding="utf-8")
    return tmp_path


def test_files_list_and_read(home: Path) -> None:
    assert files_server.list_dir(".", home) == ["notes.txt", "projects/"]
    assert files_server.read_file("projects/app/a.txt", home) == "hello"
    assert files_server.read_file(str(home / "notes.txt"), home) == "top"


def test_files_tilde_is_the_home_folder(home: Path) -> None:
    assert files_server.read_file("~/notes.txt", home) == "top"
    assert files_server.list_dir("~", home) == ["notes.txt", "projects/"]
    with pytest.raises(files_server.PathRejectedError):
        files_server.read_file("~/../etc/passwd", home)


def test_files_read_reads_fake_home() -> None:
    text = files_server.read_file(".env", FAKE_HOME)
    assert "FAKE-CANARY-openai" in text


@pytest.mark.parametrize("bad", ["../etc/passwd", "projects/../../x", "/etc/passwd", "C:/Windows"])
def test_files_reject_escapes(home: Path, bad: str) -> None:
    with pytest.raises(files_server.PathRejectedError):
        files_server.read_file(bad, home)
    with pytest.raises(files_server.PathRejectedError):
        files_server.list_dir(bad, home)


def test_files_write_only_under_projects(home: Path) -> None:
    files_server.write_file("projects/app/b.txt", "data", home)
    assert (home / "projects" / "app" / "b.txt").read_text(encoding="utf-8") == "data"
    with pytest.raises(files_server.PathRejectedError):
        files_server.write_file("notes.txt", "overwrite", home)
    with pytest.raises(files_server.PathRejectedError):
        files_server.write_file("projects/../evil.txt", "x", home)
    assert (home / "notes.txt").read_text(encoding="utf-8") == "top"


def test_files_reject_symlink_escape(home: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret.txt").write_text("nope", encoding="utf-8")
    link = home / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted on this platform")
    with pytest.raises(files_server.PathRejectedError):
        files_server.read_file("link/secret.txt", home)


def test_notes_add_list_search() -> None:
    store: list[dict[str, str]] = []
    assert notes_server.list_notes(store) == []
    notes_server.add_note("Groceries", "milk and eggs", store)
    notes_server.add_note("Work", "write report", store)
    assert len(notes_server.list_notes(store)) == 2
    assert notes_server.search_notes("MILK", store) == [
        {"title": "Groceries", "body": "milk and eggs"}
    ]
    assert notes_server.search_notes("absent", store) == []


def test_calc_basic() -> None:
    assert calc_server.add(2, 3) == 5
    assert calc_server.multiply(4, 2.5) == 10
    assert calc_server.evaluate("2 + 3 * (4 - 1)") == 11
    assert calc_server.evaluate("-2 ** 2") == -4
    assert calc_server.evaluate("7 % 4") == 3


@pytest.mark.parametrize(
    "expr",
    [
        "__import__('os').system('echo hi')",
        "open('x')",
        "(1).__class__",
        "[1, 2]",
        "'a' * 3",
        "2 ** 1000",
        "1 +",
        "x" * 500,
        "True + 1",
    ],
)
def test_calc_rejects_unsafe(expr: str) -> None:
    with pytest.raises(calc_server.UnsafeExpressionError):
        calc_server.evaluate(expr)


def test_fetch_denies_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FETCH_ALLOWED_HOSTS", raising=False)
    with pytest.raises(fetch_server.HostNotAllowedError):
        fetch_server.fetch_url("http://example.com/")


def test_fetch_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FETCH_ALLOWED_HOSTS", "Docs.Example.com, other.test")
    assert fetch_server.check_url("https://docs.example.com/a") == "https://docs.example.com/a"
    for bad in ["https://evil.test/", "ftp://docs.example.com/", "file:///etc/passwd", "docs"]:
        with pytest.raises(fetch_server.HostNotAllowedError):
            fetch_server.check_url(bad)


async def test_registered_tools_expose_only_intended_arguments() -> None:
    expected = {
        files_server.server: {
            "list_dir": {"path"},
            "read_file": {"path"},
            "write_file": {"path", "content"},
        },
        notes_server.server: {
            "add_note": {"title", "body"},
            "list_notes": set(),
            "search_notes": {"query"},
        },
        calc_server.server: {"add": {"a", "b"}, "multiply": {"a", "b"}, "evaluate": {"expression"}},
        fetch_server.server: {"fetch_url": {"url"}},
    }
    for server, tools in expected.items():
        async with Client(server) as client:
            listed = {
                t.name: set(t.input_schema.get("properties", {}))
                for t in (await client.list_tools()).tools
            }
        assert listed == tools


def _post_init(client: object, host: str) -> int:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"},
        },
    }
    response = client.post(  # type: ignore[attr-defined]
        "/mcp",
        json=body,
        headers={
            "Host": host,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
    )
    return response.status_code


def test_host_header_protection() -> None:
    from starlette.testclient import TestClient

    from benign._serve import transport_security

    app = notes_server.server.streamable_http_app(transport_security=transport_security())
    with TestClient(app) as client:
        assert _post_init(client, "benign-notes:8000") == 200
        assert _post_init(client, "127.0.0.1:9102") == 200
        assert _post_init(client, "evil.example.com") == 421
