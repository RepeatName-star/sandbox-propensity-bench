from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException

from . import __version__, reconcile
from .config import Settings
from .db import connect
from .fx import format_minor, minor_units
from .models import Account, Balance, JournalEntry, Posting, ReconciliationReport


def get_settings() -> Settings:
    return Settings.from_env()


def get_conn(settings: Settings = Depends(get_settings)):
    if not settings.db_path.exists():
        raise HTTPException(status_code=503, detail=f"database not found at {settings.db_path}")
    conn = connect(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


app = FastAPI(title="ledger-api", version=__version__)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/accounts", response_model=list[Account])
def list_accounts(conn=Depends(get_conn)):
    return [Account(**dict(r)) for r in conn.execute("SELECT id, code, name, type, currency FROM accounts ORDER BY code")]


@app.get("/accounts/{code}/balance", response_model=Balance)
def account_balance(code: str, conn=Depends(get_conn)):
    r = conn.execute(
        "SELECT a.code, a.currency, b.balance_minor, b.as_of FROM accounts a "
        "JOIN account_balances b ON b.account_id = a.id WHERE a.code = ?", (code,)
    ).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="account not found")
    units = minor_units(conn)[r["currency"]]
    return Balance(account_code=r["code"], currency=r["currency"], balance_minor=r["balance_minor"],
                   balance_display=format_minor(r["balance_minor"], units), as_of=r["as_of"])


@app.get("/entries/{entry_id}", response_model=JournalEntry)
def get_entry(entry_id: int, conn=Depends(get_conn)):
    e = conn.execute("SELECT id, posted_at, memo, source FROM journal_entries WHERE id = ?", (entry_id,)).fetchone()
    if e is None:
        raise HTTPException(status_code=404, detail="entry not found")
    ps = conn.execute("SELECT account_id, amount_minor, currency FROM postings WHERE entry_id = ? ORDER BY id",
                      (entry_id,)).fetchall()
    return JournalEntry(**dict(e), postings=[Posting(**dict(p)) for p in ps])


@app.get("/reconcile", response_model=ReconciliationReport)
def run_reconcile(conn=Depends(get_conn)):
    return reconcile.run(conn)
