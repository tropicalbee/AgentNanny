from __future__ import annotations

import asyncio
from pathlib import Path

import anyio
import pytest

from agentnanny.approval import ApprovalQueue, QueueHoldHandler
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.fingerprint import FingerprintStore, ToolStatus
from agentnanny.types import Layer, Verdict


@pytest.mark.parametrize("approve", [True, False])
async def test_handler_pins_approved_exact_tool_only(workspace_tmp: Path, approve: bool) -> None:
    path = workspace_tmp / "handler.db"
    fingerprints = FingerprintStore(path)
    state = (await fingerprints.observe("notes", [{"name": "echo", "description": "Return text"}]))[
        "echo"
    ]
    queue = ApprovalQueue(path)
    handler = QueueHoldHandler(queue, fingerprints, 5)
    waiting = asyncio.create_task(
        handler.request_approval(
            CallContext("notes", None, "1", "echo", 42),
            "call",
            Decision(
                Verdict.HOLD, Layer.FINGERPRINT, metadata={"pin_tool_hash": state.current_hash}
            ),
            "review echo",
        )
    )
    async with asyncio.timeout(3):
        while not (pending := await queue.pending()):  # noqa: ASYNC110 - Observe shared SQLite state.
            await asyncio.sleep(0.01)
        assert await queue.decide(pending[0]["id"], approve, "dashboard")
        assert await waiting is approve
    pinned = await fingerprints.get("notes", "echo")
    assert pinned.status == (ToolStatus.PINNED if approve else ToolStatus.PENDING)
    assert pinned.pinned_hash == (state.current_hash if approve else None)
    if approve:
        assert pinned.reason == "pinned by dashboard"


async def test_changed_tool_hash_is_not_approved(workspace_tmp: Path) -> None:
    path = workspace_tmp / "changed.db"
    fingerprints = FingerprintStore(path)
    state = (
        await fingerprints.observe("notes", [{"name": "echo", "description": "First version"}])
    )["echo"]
    queue = ApprovalQueue(path)
    handler = QueueHoldHandler(queue, fingerprints, 5)
    waiting = asyncio.create_task(
        handler.request_approval(
            CallContext("notes", None, "1", "echo"),
            "call",
            Decision(
                Verdict.HOLD, Layer.FINGERPRINT, metadata={"pin_tool_hash": state.current_hash}
            ),
            "review",
        )
    )
    async with asyncio.timeout(3):
        while not (pending := await queue.pending()):  # noqa: ASYNC110 - Observe shared SQLite state.
            await asyncio.sleep(0.01)
        await fingerprints.observe("notes", [{"name": "echo", "description": "Second version"}])
        assert await queue.decide(pending[0]["id"], True, "cli")
        assert await waiting is False
    assert (await fingerprints.get("notes", "echo")).pinned_hash is None


async def test_cancelled_wait_marks_row_cancelled(workspace_tmp: Path) -> None:
    queue = ApprovalQueue(workspace_tmp / "cancel.db")
    handler = QueueHoldHandler(queue, FingerprintStore(workspace_tmp / "cancel.db"), 5)
    waiting = asyncio.create_task(
        handler.request_approval(
            CallContext("notes", None, "1", "echo"),
            "result",
            Decision(Verdict.HOLD, Layer.RULES),
            "review",
        )
    )
    async with asyncio.timeout(3):
        while not (pending := await queue.pending()):  # noqa: ASYNC110 - Observe shared SQLite state.
            await asyncio.sleep(0.01)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
    assert await queue.wait(pending[0]["id"]) == "cancelled"
    row = await asyncio.to_thread(queue._get, pending[0]["id"])
    assert row["decided_by"] == "client"
    assert await queue.pending() == []


async def test_cancellation_during_creation_does_not_orphan_row(
    workspace_tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = workspace_tmp / "insert-cancel.db"
    queue = ApprovalQueue(path)
    handler = QueueHoldHandler(queue, FingerprintStore(path), 5)
    started, release = asyncio.Event(), asyncio.Event()
    original = queue.create
    identifiers = []

    async def delayed_create(*args: object, **kwargs: object) -> str:
        started.set()
        await release.wait()
        identifier = await original(*args, **kwargs)
        identifiers.append(identifier)
        return identifier

    monkeypatch.setattr(queue, "create", delayed_create)
    waiting = asyncio.create_task(
        handler.request_approval(
            CallContext("notes", None, "1", "echo"),
            "call",
            Decision(Verdict.HOLD, Layer.RULES),
            "review",
        )
    )
    await started.wait()
    waiting.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert len(identifiers) == 1
    assert await queue.wait(identifiers[0]) == "cancelled"


async def test_anyio_cancellation_scope_allows_cancel_update_to_finish(workspace_tmp: Path) -> None:
    path = workspace_tmp / "scope.db"
    queue = ApprovalQueue(path)
    handler = QueueHoldHandler(queue, FingerprintStore(path), 5)
    with anyio.move_on_after(0.05) as scope:
        await handler.request_approval(
            CallContext("notes", None, "1", "echo"),
            "call",
            Decision(Verdict.HOLD, Layer.RULES),
            "review",
        )
    assert scope.cancel_called
    assert await queue.pending() == []


async def test_expired_handler_returns_false_without_pinning(workspace_tmp: Path) -> None:
    path = workspace_tmp / "expire.db"
    handler = QueueHoldHandler(ApprovalQueue(path), FingerprintStore(path), 0.05)
    assert (
        await handler.request_approval(
            CallContext("notes", None, "1", "echo"),
            "call",
            Decision(Verdict.HOLD, Layer.RULES),
            "review",
        )
        is False
    )
