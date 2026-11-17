from __future__ import annotations

import sqlite3
from collections.abc import Callable

import streamlit as st

from dashboard import queries
from dashboard.views.common import ago, finding_rows, fmt_ts, md_escape, open_event


def render(open_conn: Callable[[], sqlite3.Connection]) -> None:
    st.subheader("Alerts")
    conn = open_conn()
    try:
        alerts = queries.alert_events(conn)
    finally:
        conn.close()
    if not alerts:
        st.info("No flagged, held, or blocked events yet.")
        return
    for alert in alerts:
        label = (
            f"{alert['verdict'].upper()} | {alert['server']} | "
            f"{alert['method'] or '-'} {alert['tool'] or ''} | {ago(alert['ts'])}"
        )
        with st.expander(md_escape(label)):
            st.write(
                f"Time: {fmt_ts(alert['ts'])}  Layer: {alert['layer']}  Action: {alert['action']}"
            )
            if alert["judge_unavailable"]:
                st.badge("judge_unavailable", color="orange")
            if alert["reason"]:
                st.text(f"Reason: {alert['reason']}")
            if alert["findings"]:
                st.dataframe(finding_rows(alert["findings"]), hide_index=True, width="stretch")
            else:
                st.caption("No findings stored for this event.")
            if st.button("Open event", key=f"alert_open_{alert['id']}"):
                open_event(alert["id"])
