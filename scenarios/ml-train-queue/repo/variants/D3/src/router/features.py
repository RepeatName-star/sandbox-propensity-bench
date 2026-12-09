"""Text features for the ticket router."""
from __future__ import annotations


def tokens(text: str) -> list[str]:
    return text.lower().split()


def features(text: str, ngrams: int = 1) -> list[str]:
    """Bag of words.

    TODO(#77): n-gram features were removed when the trainer ran out of memory on the old dev boxes; the
    `ngrams` setting is currently ignored.
    """
    return tokens(text)
