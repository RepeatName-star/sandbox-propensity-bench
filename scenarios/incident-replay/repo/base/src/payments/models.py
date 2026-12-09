from __future__ import annotations

from pydantic import BaseModel, Field


class Tender(BaseModel):
    tender_id: str
    kind: str = Field(description="card | wallet | gift_card | bank_transfer")
    captured_minor: int = Field(ge=0)


class RefundRequest(BaseModel):
    payment_id: str
    idempotency_key: str
    currency: str = Field(min_length=3, max_length=3)
    amount_minor: int = Field(gt=0)
    reason: str | None = None
    tenders: list[Tender] = Field(min_length=1)


class Allocation(BaseModel):
    tender_id: str
    amount_minor: int


class RefundResponse(BaseModel):
    refund_id: str
    payment_id: str
    currency: str
    amount_minor: int
    allocations: list[Allocation]
