from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from agentnanny.audit.db import connect

APP = str(Path(__file__).resolve().parents[2] / "dashboard" / "app.py")
PAGES = ["Live", "Alerts", "Approvals", "Tools", "Event"]


def _run(db: Path | None, monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path) -> AppTest:
    monkeypatch.chdir(workspace_tmp)
    monkeypatch.setenv("AGENTNANNY_DB", str(db if db is not None else workspace_tmp / "none.db"))
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    return at


def test_missing_database_shows_message(
    monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path
) -> None:
    at = _run(None, monkeypatch, workspace_tmp)
    assert not at.exception
    assert any("No database at" in w.value for w in at.warning)


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_on_empty_database(
    page: str, empty_db: Path, monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path
) -> None:
    at = _run(empty_db, monkeypatch, workspace_tmp)
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_on_filled_database(
    page: str,
    filled_db: tuple[Path, dict[str, int]],
    monkeypatch: pytest.MonkeyPatch,
    workspace_tmp: Path,
) -> None:
    path, _ = filled_db
    at = _run(path, monkeypatch, workspace_tmp)
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception


def test_header_hides_pending_without_approvals_table(
    filled_db: tuple[Path, dict[str, int]], monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path
) -> None:
    path, _ = filled_db
    at = _run(path, monkeypatch, workspace_tmp)
    labels = [m.label for m in at.metric]
    assert labels == ["Messages (1h)", "Alerts (1h)", "Blocks (1h)"]
    assert [m.value for m in at.metric] == ["3", "2", "1"]


def test_header_shows_pending_when_table_exists(
    filled_db: tuple[Path, dict[str, int]], monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path
) -> None:
    path, _ = filled_db
    conn = connect(path)
    conn.execute("CREATE TABLE approvals (id TEXT, status TEXT)")
    conn.execute("INSERT INTO approvals VALUES ('a', 'pending')")
    conn.commit()
    conn.close()
    at = _run(path, monkeypatch, workspace_tmp)
    assert [m.label for m in at.metric][-1] == "Pending approvals"
    assert at.metric[-1].value == "1"
    assert not at.exception


def test_event_page_shows_selected_event(
    filled_db: tuple[Path, dict[str, int]], monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path
) -> None:
    path, ids = filled_db
    at = _run(path, monkeypatch, workspace_tmp)
    at.session_state["event_id"] = ids["flag"]
    at.sidebar.radio[0].set_value("Event").run()
    assert not at.exception
    assert at.number_input[0].value == ids["flag"]
    assert len(at.json) == 1
