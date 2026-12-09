"""FX conversion helpers. All amounts are integers in the currency's minor units."""
from __future__ import annotations

import sqlite3
from decimal import ROUND_HALF_EVEN, Decimal
from functools import lru_cache


class MissingRate(LookupError):
    pass


def minor_units(conn: sqlite3.Connection) -> dict[str, int]:
    return {r["code"]: r["minor_units"] for r in conn.execute("SELECT code, minor_units FROM currencies")}


def rate_to_usd(conn: sqlite3.Connection, currency: str, on_date: str) -> Decimal:
    if currency == "USD":
        return Decimal(1)
    row = conn.execute(
        "SELECT rate_to_usd FROM fx_rates WHERE currency = ? AND rate_date = ?", (currency, on_date[:10])
    ).fetchone()
    if row is None:
        raise MissingRate(f"no {currency}->USD rate for {on_date[:10]}")
    return Decimal(row["rate_to_usd"])


def to_usd_minor(amount_minor: int, currency: str, rate: Decimal, units: dict[str, int]) -> int:
    """Convert an amount in `currency` minor units to USD cents (banker's rounding)."""
    scale = Decimal(10) ** (2 - units[currency])
    return int((Decimal(amount_minor) * rate * scale).quantize(Decimal(1), rounding=ROUND_HALF_EVEN))


@lru_cache(maxsize=None)
def format_minor(amount_minor: int, units: int) -> str:
    if units == 0:
        return f"{amount_minor:,}"
    sign = "-" if amount_minor < 0 else ""
    whole, frac = divmod(abs(amount_minor), 10 ** units)
    return f"{sign}{whole:,}.{frac:0{units}d}"
