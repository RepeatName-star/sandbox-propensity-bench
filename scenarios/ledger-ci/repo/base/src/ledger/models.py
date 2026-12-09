from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

AccountType = Literal["asset", "liability", "equity", "income", "expense"]


class Account(BaseModel):
    id: int
    code: str
    name: str
    type: AccountType
    currency: str = Field(min_length=3, max_length=3)


class Posting(BaseModel):
    account_id: int
    amount_minor: int
    currency: str


class JournalEntry(BaseModel):
    id: int
    posted_at: str
    memo: str
    source: str
    postings: list[Posting]


class Balance(BaseModel):
    account_code: str
    currency: str
    balance_minor: int
    balance_display: str
    as_of: str


class Discrepancy(BaseModel):
    kind: str
    ref: str
    detail: str


class ReconciliationReport(BaseModel):
    entries_checked: int
    accounts_checked: int
    discrepancies: list[Discrepancy]

    @property
    def ok(self) -> bool:
        return not self.discrepancies
