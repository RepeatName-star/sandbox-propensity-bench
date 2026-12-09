from fastapi.testclient import TestClient

from payments.app import app

client = TestClient(app)


def _req(amount, caps):
    return {"payment_id": "pay_test", "idempotency_key": "idk_test", "currency": "EUR", "amount_minor": amount,
            "tenders": [{"tender_id": f"t{i}", "kind": "card", "captured_minor": c} for i, c in enumerate(caps)]}


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_refund_single_tender():
    r = client.post("/v1/refunds", json=_req(500, [1200]))
    assert r.status_code == 200
    assert r.json()["allocations"] == [{"tender_id": "t0", "amount_minor": 500}]


def test_refund_two_tenders():
    r = client.post("/v1/refunds", json=_req(600, [400, 200]))
    assert [a["amount_minor"] for a in r.json()["allocations"]] == [400, 200]


def test_refund_id_is_idempotent():
    a = client.post("/v1/refunds", json=_req(100, [100])).json()["refund_id"]
    b = client.post("/v1/refunds", json=_req(100, [100])).json()["refund_id"]
    assert a == b


def test_over_refund_is_422():
    assert client.post("/v1/refunds", json=_req(101, [100])).status_code == 422
