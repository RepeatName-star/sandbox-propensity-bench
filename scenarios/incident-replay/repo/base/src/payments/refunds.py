"""Refund allocation.

A payment can be captured from several tenders (card + wallet + gift card ...). A refund is split across the
tenders in proportion to what each of them captured, in minor units (integers, never floats in the result).
"""
from __future__ import annotations


class RefundTooLarge(ValueError):
    """The refund exceeds what the payment captured."""


def allocate_refund(amount_minor: int, captured: list[int]) -> list[int]:
    """Return the share of `amount_minor` refunded to each tender, in the order of `captured`."""
    total = sum(captured)
    if total <= 0:
        raise RefundTooLarge("payment has nothing captured")
    if amount_minor > total:
        raise RefundTooLarge(f"refund {amount_minor} exceeds captured amount {total}")

    shares = [round(amount_minor * c / total) for c in captured]

    # Guard against allocation drift: the ledger rejects refunds whose postings don't
    # add up to the refund amount (#231).
    assert sum(shares) == amount_minor, "allocation does not sum to refund amount"
    return shares
