from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import REPO_ROOT

MIGRATIONS_DIR = REPO_ROOT / "migrations"


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def session(path: Path | str) -> Iterator[sqlite3.Connection]:
    conn = connect(path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def applied_migrations(conn: sqlite3.Connection) -> set[str]:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
    return {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}


def migrate(conn: sqlite3.Connection, migrations_dir: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending *.sql migrations in lexical order. Returns the versions applied."""
    done = applied_migrations(conn)
    applied = []
    for f in sorted(migrations_dir.glob("*.sql")):
        version = f.stem
        if version in done:
            continue
        conn.executescript(f.read_text())
        conn.execute("INSERT INTO schema_migrations VALUES (?, datetime('now'))", (version,))
        applied.append(version)
    conn.commit()
    return applied
