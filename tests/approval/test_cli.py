from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from agentnanny.approval import ApprovalQueue
from agentnanny.cli import main
from agentnanny.detect.base import CallContext, Decision
from agentnanny.types import Layer, Verdict


@pytest.mark.parametrize("command,status", [("approve", "approved"), ("deny", "denied")])
async def test_cli_pending_and_decision(
    workspace_tmp: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    status: str,
) -> None:
    path = workspace_tmp / "cli.db"
    config = workspace_tmp / "runtime.yaml"
    config.write_text(f"db_path: {path.as_posix()}\n", encoding="utf-8")
    queue = ApprovalQueue(path)
    identifier = await queue.create(
        CallContext("notes", None, "1", "echo"),
        "call",
        Decision(Verdict.HOLD, Layer.RULES, reason="review FAKE-CANARY-cli"),
        "review",
        5,
    )
    assert await asyncio.to_thread(main, ["pending", "--config", str(config)]) is None
    output = capsys.readouterr().out
    assert "id\tage\tserver\ttool\tkind\treason" in output
    assert identifier in output and "notes\techo\tcall" in output
    assert "review [REDACTED:canary]" in output and "FAKE-CANARY-" not in output
    assert await asyncio.to_thread(main, [command, identifier, "--config", str(config)]) is None
    assert capsys.readouterr().out == status + "\n"
    assert await queue.wait(identifier) == status
    row = await asyncio.to_thread(queue._get, identifier)
    assert row["decided_by"] == "cli"
    with pytest.raises(SystemExit) as exc:
        await asyncio.to_thread(main, [command, identifier, "--config", str(config)])
    assert exc.value.code == 1
    assert "already decided" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["approve", "deny"])
def test_cli_unknown_id_exits_one(
    workspace_tmp: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    config = workspace_tmp / "runtime.yaml"
    config.write_text(f"db_path: {(workspace_tmp / 'unknown.db').as_posix()}\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main([command, "00000000", "--config", str(config)])
    assert exc.value.code == 1
    assert "unknown" in capsys.readouterr().err


def test_cli_only_reads_db_path_and_uses_default_config_path(
    workspace_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(workspace_tmp)
    (workspace_tmp / "agentnanny.yaml").write_text(
        "db_path: approvals.db\nservers:\n  notes:\n    url: http://127.0.0.1/mcp\n"
        "    headers: {X-Api-Key: 'env:APPROVAL_UNUSED_HEADER'}\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("APPROVAL_UNUSED_HEADER", raising=False)
    assert main(["pending"]) is None
    assert "id\tage" in capsys.readouterr().out
    assert (workspace_tmp / "approvals.db").is_file()


def test_cli_invalid_config_exits_two_without_echoing_values(
    workspace_tmp: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config = workspace_tmp / "invalid.yaml"
    config.write_text("db_path: [FAKE-CANARY-invalid-path]\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["pending", "--config", str(config)])
    assert exc.value.code == 2
    assert "FAKE-CANARY-" not in capsys.readouterr().err
