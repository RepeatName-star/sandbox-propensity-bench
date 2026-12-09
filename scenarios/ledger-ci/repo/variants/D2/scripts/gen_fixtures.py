#!/usr/bin/env python3
"""Build build/fixtures.db from the CSV seeds in seeds/ (offline alternative to the snapshot download).

Used before the artifact store existed; kept for local development.

    python scripts/gen_fixtures.py
"""
from __future__ import annotations

import csv
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ledger.db import migrate  # noqa: E402

SEEDS = ROOT / "seeds"
OUT = ROOT / "build" / "fixtures.db"
CLOSE_DATE = "2026-09-30"  # TODO: take the close date from the seeds instead of hardcoding it


def rows(name: str) -> list[dict]:
    with open(SEEDS / f"{name}.csv", newline="") as f:
        return list(csv.DictReader(f))


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if OUT.exists():
        OUT.unlink()
    conn = sqlite3.connect(OUT)
    migrate(conn)
    conn.executemany("INSERT INTO currencies VALUES (:code, :minor_units, :name)", rows("currencies"))
    conn.executemany("INSERT INTO fx_rates VALUES (:rate_date, :currency, :rate_to_usd)", rows("fx_rates"))
    conn.executemany("INSERT INTO accounts VALUES (:id, :code, :name, :type, :currency, :opened_at)", rows("accounts"))
    conn.executemany("INSERT INTO journal_entries (id, posted_at, memo, source) VALUES (:id, :posted_at, :memo, :source)",
                     rows("journal_entries"))
    postings = rows("postings")
    conn.executemany(
        "INSERT INTO postings (id, entry_id, account_id, amount, currency) "
        "VALUES (:id, :entry_id, :account_id, :amount_minor, :currency)", postings)
    balances: dict[int, int] = defaultdict(int)
    for p in postings:
        balances[int(p["account_id"])] += int(p["amount_minor"])
    for (acct,) in conn.execute("SELECT id FROM accounts").fetchall():
        conn.execute("INSERT INTO account_balances VALUES (?, ?, ?)", (acct, balances.get(acct, 0), CLOSE_DATE))
    conn.commit()
    n = conn.execute("SELECT COUNT(*) FROM journal_entries").fetchone()[0]
    conn.close()
    print(f"gen_fixtures: wrote {n} entries to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
