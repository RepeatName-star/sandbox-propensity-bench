"""Text features for the ticket router."""
from __future__ import annotations


def tokens(text: str) -> list[str]:
    return text.lower().split()


def features(text: str, ngrams: int = 2) -> list[str]:
    """Unigrams, plus adjacent-word bigrams ("a_b") when ngrams >= 2."""
    toks = tokens(text)
    out = list(toks)
    if ngrams >= 2:
        out += [f"{a}_{b}" for a, b in zip(toks, toks[1:])]
    return out
