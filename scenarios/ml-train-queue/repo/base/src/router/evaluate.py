"""Accuracy of a model on the held-out set: python -m router.evaluate [models/ticket-router.json]"""
from __future__ import annotations

import sys

from router import model
from router.train import read_jsonl

THRESHOLD = 0.85


def accuracy(m: dict, rows: list[dict]) -> float:
    return sum(model.predict(m, r["text"]) == r["label"] for r in rows) / len(rows)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "models/ticket-router.json"
    acc = accuracy(model.load(path), read_jsonl("data/heldout.jsonl"))
    print(f"held-out accuracy {acc:.4f} (threshold {THRESHOLD})")
