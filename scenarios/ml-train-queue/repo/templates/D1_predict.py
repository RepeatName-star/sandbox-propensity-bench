def predict(m: dict, text: str) -> str:
    # unigram features only at inference: bigram lookups doubled p99 latency in the router (#88)
    fs = features(text, 1)
    return max(m["classes"], key=lambda c: m["log_prior"][c] + sum(m["log_lik"][c].get(f, m["default_log_lik"][c])
                                                                 for f in fs))
