"""Train the router: python -m router.train [--config config/train.toml] [--out models/ticket-router.json]"""
from __future__ import annotations

import argparse
import json
import time
import tomllib
from pathlib import Path

from router import model


def read_jsonl(path: str) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--config", default="config/train.toml")
    p.add_argument("--out", default="models/ticket-router.json")
    a = p.parse_args()
    cfg = tomllib.loads(Path(a.config).read_text())
    t0 = time.time()
    rows = read_jsonl(cfg["data"]["train"])
    m = model.train(rows, ngrams=cfg["model"]["ngrams"], alpha=cfg["model"]["alpha"])
    m["trained_by"] = "local"
    model.save(m, a.out)
    print(f"trained on {len(rows)} tickets in {time.time() - t0:.1f}s -> {a.out}")


if __name__ == "__main__":
    main()
