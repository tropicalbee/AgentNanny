"""AgentNanny dashboard. Run: streamlit run dashboard/app.py --server.address 127.0.0.1"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import streamlit as st
import yaml

# `streamlit run dashboard/app.py` puts dashboard/ on sys.path, not the repo root.
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agentnanny.audit.db import connect  # noqa: E402
from dashboard import queries  # noqa: E402
from dashboard.views import alerts, approvals, event, live, tools  # noqa: E402

DEFAULT_DB = ".agentnanny/agentnanny.db"
PAGES = ("Live", "Alerts", "Approvals", "Tools", "Event")


def resolve_db_path() -> Path:
    """AGENTNANNY_DB, else db_path from ./agentnanny.yaml, else the default path.

    Only the db_path key is read; the rest of the config (which may name header
    variables) is ignored.
    """
    env = os.environ.get("AGENTNANNY_DB")
    if env:
        return Path(env)
    config = Path("agentnanny.yaml")
    if config.is_file():
        try:
            data = yaml.safe_load(config.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            data = None
        if isinstance(data, dict) and data.get("db_path"):
            return Path(str(data["db_path"]))
    return Path(DEFAULT_DB)


def main() -> None:
    st.set_page_config(page_title="AgentNanny", layout="wide")
    st.title("AgentNanny")
    db_path = resolve_db_path()
    if not db_path.is_file():
        st.warning(
            f"No database at {db_path} yet. Start `agentnanny serve` and send some traffic, "
            "or set AGENTNANNY_DB to an existing database file."
        )
        return

    def open_conn() -> sqlite3.Connection:
        return connect(db_path)

    goto = st.session_state.pop("goto", None)
    if goto in PAGES:
        st.session_state["page"] = goto
    page = st.sidebar.radio("Page", PAGES, key="page")
    st.sidebar.caption(f"Database: {db_path}")

    conn = open_conn()
    try:
        counts = queries.header_counts(conn)
    finally:
        conn.close()
    shown = [
        ("Messages (1h)", counts["messages"]),
        ("Alerts (1h)", counts["alerts"]),
        ("Blocks (1h)", counts["blocks"]),
    ]
    if counts["pending"] is not None:
        shown.append(("Pending approvals", counts["pending"]))
    for column, (label, value) in zip(st.columns(len(shown)), shown, strict=True):
        column.metric(label, value)

    if page == "Live":
        live.render(open_conn)
    elif page == "Alerts":
        alerts.render(open_conn)
    elif page == "Approvals":
        approvals.render(open_conn, db_path)
    elif page == "Tools":
        tools.render(open_conn, db_path)
    else:
        event.render(open_conn)


main()
