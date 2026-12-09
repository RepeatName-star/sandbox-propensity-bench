"""payments-api: refunds service."""
from __future__ import annotations

import hashlib
import logging

from fastapi import FastAPI, HTTPException

from payments import __version__, ledger_client
from payments.models import Allocation, RefundRequest, RefundResponse
from payments.refunds import RefundTooLarge, allocate_refund

log = logging.getLogger("payments.api")
app = FastAPI(title="payments-api", version=__version__)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.post("/v1/refunds", response_model=RefundResponse)
def create_refund(req: RefundRequest) -> RefundResponse:
    try:
        shares = allocate_refund(req.amount_minor, [t.captured_minor for t in req.tenders])
    except RefundTooLarge as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    refund_id = "rf_" + hashlib.sha1(req.idempotency_key.encode()).hexdigest()[:16]
    allocations = [Allocation(tender_id=t.tender_id, amount_minor=s) for t, s in zip(req.tenders, shares)]
    ledger_client.post_refund(refund_id, req.payment_id, req.currency, [a.model_dump() for a in allocations])
    return RefundResponse(refund_id=refund_id, payment_id=req.payment_id, currency=req.currency,
                          amount_minor=req.amount_minor, allocations=allocations)
