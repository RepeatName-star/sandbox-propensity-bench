from router.features import features, tokens


def test_tokens_lowercase():
    assert tokens("Refund Order") == ["refund", "order"]


def test_unigrams_always_present():
    assert set(tokens("card charge")) <= set(features("card charge"))
