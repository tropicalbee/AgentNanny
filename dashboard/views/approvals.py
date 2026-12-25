from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import streamlit as st

from dashboard import actions, queries
from dashboard.views.common import fmt_ts

MESSAGE_KEY = "approvals_message"


def _remaining(expires_at: float, now: float) -> str:
    seconds = int(expires_at - now)
    if seconds <= 0:
        return "expired"
    return f"{seconds // 60}m {seconds % 60:02d}s"


def render(open_conn: Callable[[], sqlite3.Connection], db_path: Path) -> None:
    st.subheader("Approvals")
    try:
        import agentnanny.approval  # noqa: F401
    except ImportError:
        st.write("Approvals become available when the approval module is installed.")
        return
    _queue(open_conn, db_path)


@st.fragment(run_every=2)
def _queue(open_conn: Callable[[], sqlite3.Connection], db_path: Path) -> None:
    conn = open_conn()
    try:
        pending = queries.pending_approvals(conn)
        decided = queries.decided_approvals(conn, limit=50)
    finally:
        conn.close()
    message = st.session_state.get(MESSAGE_KEY)
    if message:
        st.info(message)
    now = time.time()
    st.markdown("**Pending**")
    if not pending:
        st.write("No pending approvals.")
    for row in pending:
        _pending_row(db_path, row, now)
    st.markdown("**Recently decided**")
    if not decided:
        st.write("No decided approvals yet.")
        return
    st.dataframe(
        [
            {
                "id": r["id"],
                "server": r["server"],
                "tool": r["tool"],
                "kind": r["kind"],
                "status": r["status"],
                "decided_by": r["decided_by"],
                "decided_at": fmt_ts(r["decided_at"]),
            }
            for r in decided
        ],
        hide_index=True,
        width="stretch",
    )


def _pending_row(db_path: Path, row: dict[str, Any], now: float) -> None:
    expired = row["expires_at"] <= now
    with st.container(border=True):
        info, buttons = st.columns([4, 1])
        info.text(
            f"{row['id']}  server {row['server']}, tool {row['tool'] or '-'}, kind {row['kind']}"
        )
        info.text(f"Reason: {row['reason']}")
        info.text(f"Summary: {row['summary']}")
        info.caption(
            f"Created {fmt_ts(row['created_at'])}. Expires in {_remaining(row['expires_at'], now)}."
        )
        if expired:
            buttons.write("expired")
            return
        for label, approve in (("Approve", True), ("Deny", False)):
            if buttons.button(label, key=f"{label.lower()}_{row['id']}"):
                ok = actions.decide_approval(db_path, row["id"], approve)
                st.session_state[MESSAGE_KEY] = (
                    f"Approval {row['id']} {'approved' if approve else 'denied'}."
                    if ok
                    else f"Approval {row['id']} was already decided or has expired."
                )
                st.rerun(scope="app")
