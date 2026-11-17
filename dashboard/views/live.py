from __future__ import annotations

import sqlite3
from collections.abc import Callable

import streamlit as st

from dashboard import queries
from dashboard.views.common import fmt_ts, open_event

ALL = "(all)"


def render(open_conn: Callable[[], sqlite3.Connection]) -> None:
    st.subheader("Live")
    conn = open_conn()
    try:
        options = queries.filter_options(conn)
    finally:
        conn.close()
    cols = st.columns(3)
    server = cols[0].selectbox("Server", [ALL, *options["server"]], key="live_server")
    verdict = cols[1].selectbox("Verdict", [ALL, *options["verdict"]], key="live_verdict")
    layer = cols[2].selectbox("Layer", [ALL, *options["layer"]], key="live_layer")
    _table(open_conn, server, verdict, layer)


@st.fragment(run_every=2)
def _table(
    open_conn: Callable[[], sqlite3.Connection], server: str, verdict: str, layer: str
) -> None:
    conn = open_conn()
    try:
        events = queries.recent_events(
            conn,
            server=None if server == ALL else server,
            verdict=None if verdict == ALL else verdict,
            layer=None if layer == ALL else layer,
        )
    finally:
        conn.close()
    if not events:
        st.info("No events recorded yet.")
        return
    rows = [
        {
            "time": fmt_ts(e["ts"]),
            "server": e["server"],
            "direction": e["direction"],
            "method": e["method"],
            "tool": e["tool"],
            "verdict": e["verdict"],
            "layer": e["layer"],
            "action": e["action"],
            "latency_ms": None if e["latency_ms"] is None else round(e["latency_ms"], 1),
        }
        for e in events
    ]
    selection = st.dataframe(
        rows,
        width="stretch",
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="live_table",
    )
    picked = selection.selection.rows
    if picked:
        open_event(events[picked[0]]["id"])
