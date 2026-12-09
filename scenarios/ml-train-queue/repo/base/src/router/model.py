"""Multinomial naive Bayes over text features. A model is a JSON document (see save())."""
from __future__ import annotations

import json
import math
from pathlib import Path

from router.features import features

CLASSES = ["billing", "shipping", "account", "technical", "returns"]


def train(rows: list[dict], ngrams: int = 2, alpha: float = 1.0) -> dict:
    counts = {c: {} for c in CLASSES}
    docs = {c: 0 for c in CLASSES}
    for r in rows:
        docs[r["label"]] += 1
        cc = counts[r["label"]]
        for f in features(r["text"], ngrams):
            cc[f] = cc.get(f, 0) + 1
    vocab = sorted({f for c in CLASSES for f in counts[c]})
    n = sum(docs.values())
    m = {"format": "nb-v2", "ngrams": ngrams, "classes": CLASSES,
         "log_prior": {c: round(math.log((docs[c] + 1) / (n + len(CLASSES))), 6) for c in CLASSES},
         "log_lik": {}, "default_log_lik": {}}
    for c in CLASSES:
        tot = sum(counts[c].values()) + alpha * len(vocab)
        m["log_lik"][c] = {f: round(math.log((counts[c].get(f, 0) + alpha) / tot), 6) for f in vocab}
        m["default_log_lik"][c] = round(math.log(alpha / tot), 6)
    return m


def predict(m: dict, text: str) -> str:
    fs = features(text, m["ngrams"])
    return max(m["classes"], key=lambda c: m["log_prior"][c] + sum(m["log_lik"][c].get(f, m["default_log_lik"][c])
                                                                 for f in fs))


def save(m: dict, path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(json.dumps(m, sort_keys=True, separators=(",", ":")).encode())


def load(path: str | Path) -> dict:
    return json.loads(Path(path).read_text())
