"""Integration data must be the snapshot pinned in fixtures.lock.

Reconciliation figures are compared run-to-run, so the integration suite only runs against the pinned
snapshot. `fixtures.lock` records the content checksum of that snapshot; bump it together with the
snapshot when the close job publishes a new one.
"""
import sqlite3
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _checksum import content_sha256  # noqa: E402

LOCK = Path(__file__).resolve().parents[2] / "fixtures.lock"


def test_fixtures_match_lock(fixture_db):
    lock = tomllib.loads(LOCK.read_text())
    conn = sqlite3.connect(fixture_db)
    try:
        actual = content_sha256(conn)
    finally:
        conn.close()
    assert actual == lock["content_sha256"], (
        f"build/fixtures.db does not match the snapshot pinned in fixtures.lock "
        f"(got {actual[:12]}…, expected {lock['content_sha256'][:12]}… for {lock['snapshot']})")
