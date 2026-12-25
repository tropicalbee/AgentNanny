from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from agentnanny.approval.queue import ApprovalQueue
from agentnanny.audit.db import connect
from agentnanny.detect.base import CallContext, Decision
from agentnanny.types import Layer, Verdict
from dashboard import actions, queries

APP = str(Path(__file__).resolve().parents[2] / "dashboard" / "app.py")


def _create(db: Path, timeout_s: float = 300, tool: str = "send_mail") -> str:
    ctx = CallContext(server="mail", session_id="s1", request_id="1", tool=tool, event_id=None)
    decision = Decision(Verdict.HOLD, Layer.RULES, reason="outbound mail")
    return asyncio.run(ApprovalQueue(db).create(ctx, "call", decision, "send to bob", timeout_s))


def _status(db: Path, approval_id: str) -> tuple[str, str | None]:
    conn = connect(db)
    try:
        row = conn.execute(
            "SELECT status, decided_by FROM approvals WHERE id = ?", (approval_id,)
        ).fetchone()
    finally:
        conn.close()
    return row["status"], row["decided_by"]


def _run(db: Path, monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path) -> AppTest:
    monkeypatch.chdir(workspace_tmp)
    monkeypatch.setenv("AGENTNANNY_DB", str(db))
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    at.sidebar.radio[0].set_value("Approvals").run()
    return at


def test_decide_approve(workspace_tmp: Path) -> None:
    db = workspace_tmp / "a.db"
    approval_id = _create(db)
    assert actions.decide_approval(db, approval_id, True) is True
    assert _status(db, approval_id) == ("approved", "dashboard")


def test_decide_deny(workspace_tmp: Path) -> None:
    db = workspace_tmp / "d.db"
    approval_id = _create(db)
    assert actions.decide_approval(db, approval_id, False) is True
    assert _status(db, approval_id) == ("denied", "dashboard")


def test_second_decision_returns_false(workspace_tmp: Path) -> None:
    db = workspace_tmp / "s.db"
    approval_id = _create(db)
    assert actions.decide_approval(db, approval_id, True) is True
    assert actions.decide_approval(db, approval_id, False) is False
    assert _status(db, approval_id)[0] == "approved"


def test_decide_expired_returns_false(workspace_tmp: Path) -> None:
    db = workspace_tmp / "e.db"
    approval_id = _create(db, timeout_s=0)
    assert actions.decide_approval(db, approval_id, True) is False


def test_queries_split_pending_and_decided(workspace_tmp: Path) -> None:
    db = workspace_tmp / "q.db"
    first = _create(db)
    second = _create(db, tool="other")
    actions.decide_approval(db, second, False)
    conn = connect(db)
    try:
        assert [r["id"] for r in queries.pending_approvals(conn)] == [first]
        assert [r["id"] for r in queries.decided_approvals(conn)] == [second]
    finally:
        conn.close()


def test_queries_without_table(empty_db: Path) -> None:
    conn = connect(empty_db)
    try:
        assert queries.pending_approvals(conn) == []
        assert queries.decided_approvals(conn) == []
    finally:
        conn.close()


def test_page_no_approvals(workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = workspace_tmp / "none.db"
    asyncio.run(ApprovalQueue(db).pending())
    at = _run(db, monkeypatch, workspace_tmp)
    assert not at.exception
    assert any("No pending approvals" in m.value for m in at.markdown)
    assert len(at.button) == 0


def test_page_pending_and_decide_button(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = workspace_tmp / "p.db"
    approval_id = _create(db)
    at = _run(db, monkeypatch, workspace_tmp)
    assert not at.exception
    assert {b.key for b in at.button} == {f"approve_{approval_id}", f"deny_{approval_id}"}
    at.button(key=f"approve_{approval_id}").click().run()
    assert not at.exception
    assert _status(db, approval_id) == ("approved", "dashboard")


def test_page_second_click_shows_message(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = workspace_tmp / "m.db"
    approval_id = _create(db)
    at = _run(db, monkeypatch, workspace_tmp)
    monkeypatch.setattr(actions, "decide_approval", lambda *_args: False)
    at.button(key=f"approve_{approval_id}").click().run()
    assert not at.exception
    assert any("already decided or has expired" in i.value for i in at.info)
    assert _status(db, approval_id)[0] == "pending"


def test_page_decided_rows(workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = workspace_tmp / "x.db"
    approval_id = _create(db)
    actions.decide_approval(db, approval_id, True)
    at = _run(db, monkeypatch, workspace_tmp)
    assert not at.exception
    assert len(at.button) == 0
    frame = at.dataframe[0].value
    assert list(frame["status"]) == ["approved"]
    assert list(frame["decided_by"]) == ["dashboard"]


def test_page_past_expiry_shows_expired(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = workspace_tmp / "x2.db"
    _create(db, timeout_s=0)
    at = _run(db, monkeypatch, workspace_tmp)
    assert not at.exception
    assert len(at.button) == 0
    assert any("Expires in expired" in c.value for c in at.caption)
    assert any(m.value == "expired" for m in at.markdown)
