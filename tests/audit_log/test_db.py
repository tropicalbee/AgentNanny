from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from agentnanny.audit.db import connect, ensure_module_schema


def test_connection_settings_and_parent_directory(workspace_tmp: Path) -> None:
    path = workspace_tmp / "nested" / "audit.db"
    with closing(connect(path)) as conn:
        assert path.is_file()
        assert conn.row_factory is sqlite3.Row
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("SELECT 1 AS value").fetchone()["value"] == 1


def test_schema_registry_runs_once_and_upgrades(workspace_tmp: Path) -> None:
    with closing(connect(workspace_tmp / "schema.db")) as conn:
        ddl = "CREATE TABLE owned (value TEXT); INSERT INTO owned VALUES ('first');"
        ensure_module_schema(conn, "module", 1, ddl)
        ensure_module_schema(conn, "module", 1, ddl)
        assert conn.execute("SELECT * FROM owned").fetchall()[0][0] == "first"
        ensure_module_schema(conn, "module", 2, "ALTER TABLE owned ADD COLUMN extra INTEGER;")
        ensure_module_schema(conn, "module", 1, "CREATE TABLE should_not_exist (id INTEGER);")
        assert conn.execute("SELECT version FROM schema_meta").fetchone()[0] == 2
        assert [row[1] for row in conn.execute("PRAGMA table_info(owned)")] == ["value", "extra"]
        assert (
            conn.execute(
                "SELECT name FROM sqlite_master WHERE name = 'should_not_exist'"
            ).fetchone()
            is None
        )
        ensure_module_schema(conn, "other", 1, "CREATE TABLE other (id INTEGER)")
        assert conn.execute("SELECT COUNT(*) FROM schema_meta").fetchone()[0] == 2


def test_schema_changes_and_version_are_atomic(workspace_tmp: Path) -> None:
    with closing(connect(workspace_tmp / "atomic.db")) as conn:
        ensure_module_schema(conn, "module", 1, "CREATE TABLE owned (value TEXT);")
        with pytest.raises(sqlite3.OperationalError):
            ensure_module_schema(
                conn,
                "module",
                2,
                "ALTER TABLE owned ADD COLUMN extra INTEGER; THIS IS INVALID SQL;",
            )
        assert conn.execute("SELECT version FROM schema_meta").fetchone()[0] == 1
        assert [row[1] for row in conn.execute("PRAGMA table_info(owned)")] == ["value"]
        assert not conn.in_transaction


def test_schema_handles_semicolons_in_literals_and_triggers(workspace_tmp: Path) -> None:
    with closing(connect(workspace_tmp / "statements.db")) as conn:
        ensure_module_schema(
            conn,
            "module",
            1,
            """CREATE TABLE source (value TEXT);
            CREATE TABLE copied (value TEXT);
            CREATE TRIGGER copy AFTER INSERT ON source BEGIN
                INSERT INTO copied VALUES (NEW.value);
                INSERT INTO copied VALUES ('semicolon; in literal');
            END;
            INSERT INTO source VALUES ('original');""",
        )
        assert [row[0] for row in conn.execute("SELECT * FROM copied")] == [
            "original",
            "semicolon; in literal",
        ]


def test_wal_reader_keeps_snapshot_while_another_connection_writes(workspace_tmp: Path) -> None:
    path = workspace_tmp / "wal.db"
    with closing(connect(path)) as writer, closing(connect(path)) as reader:
        writer.execute("CREATE TABLE entries (value INTEGER)")
        writer.execute("INSERT INTO entries VALUES (1)")
        writer.commit()
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 1
        writer.execute("INSERT INTO entries VALUES (2)")
        writer.commit()
        assert reader.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 1
        reader.commit()
        assert reader.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 2


def test_foreign_keys_are_enforced(workspace_tmp: Path) -> None:
    with closing(connect(workspace_tmp / "foreign.db")) as conn:
        conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE child (parent_id INTEGER REFERENCES parent(id))")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO child VALUES (42)")


def test_simultaneous_schema_registration(workspace_tmp: Path) -> None:
    path = workspace_tmp / "concurrent.db"

    def register(index: int) -> None:
        with closing(connect(path)) as conn:
            ensure_module_schema(conn, "shared", 1, "CREATE TABLE owned (value INTEGER);")
            with conn:
                conn.execute("INSERT INTO owned VALUES (?)", (index,))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(register, range(12)))
    with closing(connect(path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM owned").fetchone()[0] == 12
