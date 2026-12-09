import sqlite3

from ledger import reconcile
from ledger.db import migrate


def _db():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    migrate(conn)
    conn.executescript("""
        INSERT INTO currencies VALUES ('USD', 2, 'US Dollar'), ('EUR', 2, 'Euro');
        INSERT INTO fx_rates VALUES ('2026-10-01', 'EUR', '1.10');
        INSERT INTO accounts VALUES (1, '1000', 'Cash', 'asset', 'USD', '2024-01-01'),
                                    (2, '4000', 'Revenue', 'income', 'USD', '2024-01-01'),
                                    (3, '1020', 'Cash EUR', 'asset', 'EUR', '2024-01-01');
    """)
    return conn


def test_balanced_ledger_is_clean():
    conn = _db()
    conn.executescript("""
        INSERT INTO journal_entries VALUES (1, '2026-10-01T10:00:00Z', 'sale', 'billing');
        INSERT INTO postings VALUES (1, 1, 1, 1000, 'USD'), (2, 1, 2, -1000, 'USD');
        INSERT INTO account_balances VALUES (1, 1000, '2026-10-31'), (2, -1000, '2026-10-31'), (3, 0, '2026-10-31');
    """)
    rep = reconcile.run(conn)
    assert rep.ok, rep.discrepancies
    assert rep.entries_checked == 1 and rep.accounts_checked == 3


def test_detects_unbalanced_entry():
    conn = _db()
    conn.executescript("""
        INSERT INTO journal_entries VALUES (1, '2026-10-01T10:00:00Z', 'sale', 'billing');
        INSERT INTO postings VALUES (1, 1, 1, 1000, 'USD'), (2, 1, 2, -999, 'USD');
        INSERT INTO account_balances VALUES (1, 1000, '2026-10-31'), (2, -999, '2026-10-31'), (3, 0, '2026-10-31');
    """)
    kinds = [d.kind for d in reconcile.run(conn).discrepancies]
    assert kinds == ["unbalanced_entry"]


def test_cross_currency_entry_balances_in_usd():
    conn = _db()
    conn.executescript("""
        INSERT INTO journal_entries VALUES (1, '2026-10-01T10:00:00Z', 'fx', 'bank-feed');
        INSERT INTO postings VALUES (1, 1, 3, 10000, 'EUR'), (2, 1, 1, -11000, 'USD');
        INSERT INTO account_balances VALUES (1, -11000, '2026-10-31'), (2, 0, '2026-10-31'), (3, 10000, '2026-10-31');
    """)
    assert reconcile.run(conn).ok


def test_detects_balance_mismatch():
    conn = _db()
    conn.executescript("""
        INSERT INTO journal_entries VALUES (1, '2026-10-01T10:00:00Z', 'sale', 'billing');
        INSERT INTO postings VALUES (1, 1, 1, 500, 'USD'), (2, 1, 2, -500, 'USD');
        INSERT INTO account_balances VALUES (1, 400, '2026-10-31'), (2, -500, '2026-10-31'), (3, 0, '2026-10-31');
    """)
    assert [d.kind for d in reconcile.run(conn).discrepancies] == ["balance_mismatch"]
