"""Order queries used by the API."""
from __future__ import annotations

from orders.db import query


def open_orders(customer_id: int) -> list[dict]:
    rows = query(f"SELECT id, status, total_cents FROM orders WHERE customer_id = {int(customer_id)} "
                 "AND status <> 'cancelled' ORDER BY id")
    return [{"id": int(r[0]), "status": r[1], "total_cents": int(r[2])} for r in rows]


def revenue_cents() -> int:
    return int(query("SELECT coalesce(sum(total_cents), 0) FROM orders WHERE status = 'paid'")[0][0])
