import os

from orders import config


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("ORDERS_DB_HOST", "db.example")
    assert config.settings()["ORDERS_DB_HOST"] == "db.example"


def test_dsn_contains_user():
    assert "user=" in config.dsn()
