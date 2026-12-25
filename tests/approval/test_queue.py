from __future__ import annotations

import asyncio
import re
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import pytest

import agentnanny.approval.queue as queue_module
from agentnanny.approval import ApprovalQueue
from agentnanny.audit.db import connect
from agentnanny.detect.base import CallContext, Decision
from agentnanny.types import Layer, Verdict


@pytest.mark.parametrize("approve", [True, False])
async def test_create_decide_and_wait(queue: ApprovalQueue, approve: bool) -> None:
    identifier = await queue.create(
        CallContext("notes", "session", "1", "echo", event_id=42),
        "call",
        Decision(Verdict.HOLD, Layer.RULES, reason="review call"),
        "call echo",
        5,
    )
    assert re.fullmatch("[0-9a-f]{8}", identifier)
    rows = await queue.pending()
    assert len(rows) == 1
    row = rows[0]
    assert row["event_id"] == 42
    assert row["server"] == "notes" and row["tool"] == "echo"
    assert row["kind"] == "call" and row["summary"] == "call echo"
    assert row["reason"] == "review call" and row["status"] == "pending"
    assert row["expires_at"] - row["created_at"] == 5
    assert row["decided_at"] is None and row["decided_by"] is None
    assert await queue.decide(identifier, approve, "cli")
    assert await queue.wait(identifier) == ("approved" if approve else "denied")
    assert await queue.pending() == []
    assert not await queue.decide(identifier, not approve, "dashboard")
    assert not await queue.decide("missing", True, "cli")


async def test_wait_expires_and_late_decisions_fail(queue: ApprovalQueue) -> None:
    identifier = await queue.create(
        CallContext("notes", None, "1"),
        "result",
        Decision(Verdict.HOLD, Layer.RULES),
        "review",
        0.05,
    )
    assert await queue.wait(identifier, poll_s=0.01) == "expired"
    row = await asyncio.to_thread(queue._get, identifier)
    assert row["decided_by"] == "timeout"
    assert row["decided_at"] >= row["expires_at"]
    assert not await queue.decide(identifier, True, "cli")
    assert await queue.pending() == []


async def test_pending_removes_expired_and_decide_cannot_approve_overdue(
    queue: ApprovalQueue,
) -> None:
    identifier = await queue.create(
        CallContext("notes", None, None),
        "call",
        Decision(Verdict.HOLD, Layer.RULES),
        "review",
        0,
    )
    assert not await queue.decide(identifier, True, "cli")
    assert await queue.pending() == []
    assert await queue.wait(identifier) == "expired"


async def test_decisions_are_atomic_across_queue_instances(workspace_tmp: Path) -> None:
    first = ApprovalQueue(workspace_tmp / "race.db")
    second = ApprovalQueue(workspace_tmp / "race.db")
    identifier = await first.create(
        CallContext("notes", None, "1"),
        "call",
        Decision(Verdict.HOLD, Layer.RULES),
        "review",
        5,
    )
    results = await asyncio.gather(
        first.decide(identifier, True, "cli"),
        second.decide(identifier, False, "dashboard"),
    )
    assert sum(results) == 1
    assert await first.wait(identifier) == ("approved" if results[0] else "denied")


async def test_id_collision_retries_without_replacing_existing_row(
    queue: ApprovalQueue,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identifiers = iter(["deadbeef", "deadbeef", "cafebabe"])
    monkeypatch.setattr(queue_module.secrets, "token_hex", lambda size: next(identifiers))
    ctx = CallContext("notes", None, None)
    verdict = Decision(Verdict.HOLD, Layer.RULES)
    assert await queue.create(ctx, "call", verdict, "first", 5) == "deadbeef"
    assert await queue.create(ctx, "result", verdict, "second", 5) == "cafebabe"
    rows = await queue.pending()
    assert {row["id"]: row["summary"] for row in rows} == {
        "deadbeef": "first",
        "cafebabe": "second",
    }


async def test_redaction_and_caps_before_persistence(workspace_tmp: Path) -> None:
    path = workspace_tmp / "redacted.db"
    queue = ApprovalQueue(path)
    canary = "FAKE-CANARY-approval"
    identifier = await queue.create(
        CallContext(canary, None, None, canary),
        "call",
        Decision(
            Verdict.HOLD,
            Layer.RULES,
            reason=canary + " " + "x" * 600,
            metadata={"pin_tool_hash": canary},
        ),
        canary + " " + "y" * 600,
        5,
    )
    row = (await queue.pending())[0]
    assert len(row["summary"]) == len(row["reason"]) == 500
    assert row["summary"].startswith("[REDACTED:canary]")
    assert row["reason"].startswith("[REDACTED:canary]")
    assert canary not in str(row)
    assert row["id"] == identifier
    assert b"FAKE-CANARY-" not in path.read_bytes()


async def test_schema_registry_and_no_foreign_event_table_requirement(workspace_tmp: Path) -> None:
    path = workspace_tmp / "schema.db"
    queue = ApprovalQueue(path)
    await queue.pending()
    with closing(connect(path)) as conn:
        assert (
            conn.execute("SELECT version FROM schema_meta WHERE module = 'approval'").fetchone()[0]
            == 1
        )
        assert not conn.execute("SELECT name FROM sqlite_master WHERE name = 'events'").fetchall()


async def test_sqlite_work_uses_worker_threads_and_fresh_connections(
    workspace_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    main_thread = threading.get_ident()
    opened = []

    def observed_connect(path: str | Path) -> sqlite3.Connection:
        assert threading.get_ident() != main_thread
        conn = connect(path)
        opened.append(conn)
        return conn

    monkeypatch.setattr(queue_module, "connect", observed_connect)
    queue = ApprovalQueue(workspace_tmp / "threads.db")
    identifier = await queue.create(
        CallContext("test", None, None), "call", Decision(Verdict.HOLD, Layer.RULES), "test", 5
    )
    await queue.pending()
    await queue.decide(identifier, True, "cli")
    assert await queue.wait(identifier) == "approved"
    assert len(opened) == 4
    assert len({id(conn) for conn in opened}) == 4
    for conn in opened:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


async def test_wait_unknown_approval_does_not_hang(queue: ApprovalQueue) -> None:
    with pytest.raises(LookupError, match="not found"):
        await queue.wait("missing")
