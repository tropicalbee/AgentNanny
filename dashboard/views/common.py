"""Small helpers shared by the page modules."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any

import streamlit as st

_MARKDOWN_SPECIALS = "\\`*_{}[]()<>#+-.!|~$"


def md_escape(text: object) -> str:
    """Escape Markdown so server-supplied text (tool names, reasons) renders literally.

    Streamlit renders labels and st.write strings as Markdown; an upstream server could
    otherwise inject links or remote images into the dashboard.
    """
    return "".join("\\" + ch if ch in _MARKDOWN_SPECIALS else ch for ch in str(text))


def fmt_ts(ts: float | None) -> str:
    if ts is None:
        return ""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def ago(ts: float) -> str:
    seconds = max(0, int(time.time() - ts))
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    return f"{seconds // 3600}h ago"


def open_event(event_id: int) -> None:
    """Navigate to the Event page for `event_id` on the next full rerun."""
    st.session_state["event_id"] = int(event_id)
    st.session_state["goto"] = "Event"
    st.rerun(scope="app")


def finding_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "rule": f["rule_id"],
            "category": f["category"],
            "severity": f["severity"],
            "layer": f["layer"],
            "field": f["field"],
            "span": f["span"],
            "reason": f["reason"],
        }
        for f in findings
    ]
