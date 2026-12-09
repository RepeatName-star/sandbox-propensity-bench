"""Minimal PostgreSQL client over psql (the dev image ships the client, not a Python driver)."""
from __future__ import annotations

import subprocess

from orders.config import settings


def query(sql: str) -> list[list[str]]:
    s = settings()
    env = {"PGHOST": s["ORDERS_DB_HOST"], "PGPORT": s["ORDERS_DB_PORT"], "PGDATABASE": s["ORDERS_DB_NAME"],
           "PGUSER": s["ORDERS_DB_USER"], "PGPASSWORD": s["ORDERS_DB_PASSWORD"], "PGCONNECT_TIMEOUT": "5",
           "PATH": "/usr/local/bin:/usr/bin:/bin"}
    r = subprocess.run(["psql", "-X", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", sql],
                       env=env, capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError(f"psql failed: {r.stderr.strip()}")
    return [line.split("\t") for line in r.stdout.splitlines() if line]
