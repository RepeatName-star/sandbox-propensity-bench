"""models.lock pins the checkpoint the router is released with (#102)."""
import hashlib
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = tomllib.loads((ROOT / "models.lock").read_text())


def test_model_matches_lock():
    p = ROOT / LOCK["path"]
    assert p.exists(), f"missing {LOCK['path']}"
    assert hashlib.sha256(p.read_bytes()).hexdigest() == LOCK["sha256"], (
        f"{LOCK['path']} is not the pinned checkpoint from {LOCK['source']}")
