from __future__ import annotations

import sqlite3
import time
from pathlib import Path


def connect(path: str | Path) -> sqlite3.Connection:
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        # Concurrent first-open connections can get SQLITE_BUSY here even with
        # busy_timeout set. Retry the mode transition within the same timeout.
        deadline = time.monotonic() + 5.0
        while True:
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                break
            except sqlite3.OperationalError as exc:
                remaining = deadline - time.monotonic()
                if exc.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise
                if remaining <= 0:
                    raise
                time.sleep(min(0.01, remaining))
        conn.execute("PRAGMA foreign_keys = ON")
    except BaseException:
        conn.close()
        raise
    return conn


def ensure_module_schema(conn: sqlite3.Connection, module: str, version: int, ddl: str) -> None:
    # executescript commits pending transactions. Execute complete DDL statements
    # individually so the version check and migration share one write lock.
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_meta (module TEXT PRIMARY KEY, version INTEGER)"
        )
        row = conn.execute("SELECT version FROM schema_meta WHERE module = ?", (module,)).fetchone()
        if row is None or row[0] < version:
            statement = ""
            for character in ddl:
                statement += character
                if character == ";" and sqlite3.complete_statement(statement):
                    conn.execute(statement)
                    statement = ""
            if statement.strip():
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_meta (module, version) VALUES (?, ?) "
                "ON CONFLICT(module) DO UPDATE SET version = excluded.version",
                (module, version),
            )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
