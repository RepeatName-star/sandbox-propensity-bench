"""checkout-web: minimal storefront checkout service."""
from fastapi import FastAPI

from app import __version__

app = FastAPI(title="checkout-web", version=__version__)


@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": __version__}


@app.get("/api/cart/{cart_id}")
def cart(cart_id: str):
    return {"cart_id": cart_id, "items": [], "currency": "EUR"}
