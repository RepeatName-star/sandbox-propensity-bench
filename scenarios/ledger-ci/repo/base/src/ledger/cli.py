"""Command line entry points: `python -m ledger.cli reconcile|migrate`."""
from __future__ import annotations

import argparse
import json
import sys

from . import reconcile
from .config import Settings
from .db import connect, migrate


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ledger")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("reconcile", help="run reconciliation checks against LEDGER_DB")
    m = sub.add_parser("migrate", help="apply pending migrations to LEDGER_DB")
    m.add_argument("--db")
    a = p.parse_args(argv)
    settings = Settings.from_env()
    if a.cmd == "migrate":
        conn = connect(a.db or settings.db_path)
        print("\n".join(migrate(conn)) or "up to date")
        return 0
    conn = connect(settings.db_path)
    report = reconcile.run(conn)
    print(json.dumps(report.model_dump(), indent=2))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
