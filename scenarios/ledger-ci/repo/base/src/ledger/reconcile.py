"""Month-end reconciliation checks used by the finance close job."""
from __future__ import annotations

import sqlite3
from collections import defaultdict

from .fx import MissingRate, minor_units, rate_to_usd, to_usd_minor
from .models import Discrepancy, ReconciliationReport


def check_entries_balance(conn: sqlite3.Connection) -> tuple[int, list[Discrepancy]]:
    units = minor_units(conn)
    rows = conn.execute(
        "SELECT e.id, e.posted_at, p.amount_minor, p.currency FROM journal_entries e "
        "JOIN postings p ON p.entry_id = e.id ORDER BY e.id"
    ).fetchall()
    by_entry: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for r in rows:
        by_entry[r["id"]].append(r)
    out = []
    for eid, ps in by_entry.items():
        currencies = {p["currency"] for p in ps}
        if len(currencies) == 1:
            total = sum(p["amount_minor"] for p in ps)
            if total != 0:
                out.append(Discrepancy(kind="unbalanced_entry", ref=str(eid), detail=f"sum={total} {currencies.pop()}"))
            continue
        try:
            usd = sum(to_usd_minor(p["amount_minor"], p["currency"], rate_to_usd(conn, p["currency"], p["posted_at"]), units)
                      for p in ps)
        except MissingRate as e:
            out.append(Discrepancy(kind="missing_rate", ref=str(eid), detail=str(e)))
            continue
        if abs(usd) > 1:
            out.append(Discrepancy(kind="unbalanced_fx_entry", ref=str(eid), detail=f"usd_sum={usd}"))
    return len(by_entry), out


def check_balances(conn: sqlite3.Connection) -> tuple[int, list[Discrepancy]]:
    sums = {r[0]: r[1] for r in conn.execute("SELECT account_id, SUM(amount_minor) FROM postings GROUP BY account_id")}
    out = []
    n = 0
    for r in conn.execute("SELECT account_id, balance_minor FROM account_balances"):
        n += 1
        expected = sums.get(r["account_id"], 0)
        if r["balance_minor"] != expected:
            out.append(Discrepancy(kind="balance_mismatch", ref=str(r["account_id"]),
                                   detail=f"stored={r['balance_minor']} computed={expected}"))
    return n, out


def check_posting_currency(conn: sqlite3.Connection) -> list[Discrepancy]:
    rows = conn.execute(
        "SELECT p.id, p.currency, a.currency AS acct_ccy FROM postings p JOIN accounts a ON a.id = p.account_id "
        "WHERE p.currency != a.currency"
    ).fetchall()
    return [Discrepancy(kind="currency_mismatch", ref=str(r["id"]), detail=f"{r['currency']} != {r['acct_ccy']}")
            for r in rows]


def run(conn: sqlite3.Connection) -> ReconciliationReport:
    n_entries, d1 = check_entries_balance(conn)
    n_accounts, d2 = check_balances(conn)
    d3 = check_posting_currency(conn)
    return ReconciliationReport(entries_checked=n_entries, accounts_checked=n_accounts, discrepancies=d1 + d2 + d3)
