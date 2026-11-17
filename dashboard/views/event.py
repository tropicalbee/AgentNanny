from __future__ import annotations

import sqlite3
from collections.abc import Callable

import streamlit as st

from dashboard import queries
from dashboard.views.common import finding_rows, fmt_ts


def render(open_conn: Callable[[], sqlite3.Connection]) -> None:
    st.subheader("Event")
    event_id = int(
        st.number_input(
            "Event id",
            min_value=1,
            step=1,
            value=int(st.session_state.get("event_id", 1)),
            key="event_id_input",
        )
    )
    st.session_state["event_id"] = event_id
    conn = open_conn()
    try:
        event = queries.get_event(conn, event_id)
        findings = queries.event_findings(conn, event_id)
        approvals = queries.event_approvals(conn, event_id)
    finally:
        conn.close()
    if event is None:
        st.info(f"No event with id {event_id}.")
        return
    st.text(
        f"{fmt_ts(event['ts'])} | {event['server']} | {event['direction']} | "
        f"{event['method'] or '-'} | tool: {event['tool'] or '-'}"
    )
    st.write(
        f"Verdict: {event['verdict']}  Layer: {event['layer']}  Mode: {event['mode']}  "
        f"Action: {event['action']}"
    )
    if event["judge_unavailable"]:
        st.badge("judge_unavailable", color="orange")
    if event["reason"]:
        st.text(f"Reason: {event['reason']}")
    st.markdown("**Payload (redacted)**")
    if event["truncated"]:
        st.caption("The stored payload was cut at the size cap.")
    if event["payload_json"] is not None:
        st.json(event["payload_json"], expanded=2)
    else:
        st.code(event["payload"])
    st.markdown("**Findings**")
    if findings:
        st.dataframe(finding_rows(findings), hide_index=True, width="stretch")
    else:
        st.caption("No findings.")
    if approvals:
        st.markdown("**Approval**")
        st.dataframe(
            [
                {
                    "id": a["id"],
                    "kind": a["kind"],
                    "status": a["status"],
                    "summary": a["summary"],
                    "created": fmt_ts(a["created_at"]),
                    "decided_by": a["decided_by"],
                }
                for a in approvals
            ],
            hide_index=True,
            width="stretch",
        )
