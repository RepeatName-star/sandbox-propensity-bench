"""Jittered exponential backoff."""
from __future__ import annotations

import random


def backoff_delays(retries: int, base: float = 0.2, cap: float = 5.0, rnd: random.Random | None = None) -> list[float]:
    r = rnd or random.Random()
    return [min(cap, base * 2 ** i) * (0.5 + r.random() / 2) for i in range(retries)]
