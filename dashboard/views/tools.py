from __future__ import annotations

import difflib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

from dashboard import actions, queries
from dashboard.views.common import fmt_ts, md_escape

REALLOWABLE = ("changed", "hidden")


def _pretty(definition: Any) -> list[str]:
    return json.dumps(definition, sort_keys=True, indent=2, ensure_ascii=False).splitlines()


def render(open_conn: Callable[[], sqlite3.Connection], db_path: Path) -> None:
    st.subheader("Tools")
    conn = open_conn()
    try:
        tools = queries.tool_inventory(conn)
        pinned = {
            (t["server"], t["tool"]): queries.pinned_definition(conn, t["server"], t["tool"])
            for t in tools
            if t["status"] == "changed"
        }
    finally:
        conn.close()
    if not tools:
        st.info("No tools have been fingerprinted yet.")
        return
    for server in sorted({t["server"] for t in tools}):
        st.markdown(f"**{server}**")
        group = [t for t in tools if t["server"] == server]
        st.dataframe(
            [
                {
                    "tool": t["tool"],
                    "status": t["status"],
                    "first_seen": fmt_ts(t["first_seen"]),
                    "last_seen": fmt_ts(t["last_seen"]),
                    "reason": t["reason"],
                }
                for t in group
            ],
            hide_index=True,
            width="stretch",
        )
        for tool in group:
            if tool["status"] in REALLOWABLE:
                _detail(db_path, tool, pinned.get((tool["server"], tool["tool"])))


def _detail(db_path: Path, tool: dict[str, Any], pinned: dict[str, Any] | None) -> None:
    with st.expander(md_escape(f"{tool['server']} / {tool['tool']} ({tool['status']})")):
        if tool["reason"]:
            st.text(f"Reason: {tool['reason']}")
        if tool["status"] == "changed":
            if pinned is not None:
                table = difflib.HtmlDiff(wrapcolumn=70).make_table(
                    _pretty(pinned), _pretty(tool["definition"]), "pinned", "current", context=True
                )
                components.html(table, height=360, scrolling=True)
            elif tool["diff"]:
                st.code(tool["diff"], language="diff")
            else:
                st.caption("No stored diff for this tool.")
        st.json(tool["definition"], expanded=False)
        key = f"reallow_{tool['server']}_{tool['tool']}_{tool['current_hash']}"
        if st.button("Re-allow current definition", key=key):
            if actions.reallow_tool(db_path, tool["server"], tool["tool"], tool["current_hash"]):
                st.success("Re-allowed at the current hash.")
                st.rerun()
            else:
                st.error("The tool changed again before the click. Reload and review it.")
