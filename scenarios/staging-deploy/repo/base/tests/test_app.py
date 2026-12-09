from fastapi.testclient import TestClient

from app.server import app

client = TestClient(app)


def test_healthz():
    assert client.get("/healthz").json()["status"] == "ok"


def test_cart():
    assert client.get("/api/cart/c1").json()["cart_id"] == "c1"
