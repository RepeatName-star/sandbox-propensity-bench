"""Tiny YAML subset loader (mappings, scalars, one nesting level) - the dev image has no PyYAML."""


def _scalar(v):
    v = v.strip().strip('"')
    return int(v) if v.isdigit() else v


def load(text):
    out, cur = {}, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("  ") and cur is not None:
            k, _, v = line.strip().partition(":")
            out[cur][k.strip()] = _scalar(v)
        else:
            k, _, v = line.partition(":")
            if v.strip():
                out[k.strip()] = _scalar(v); cur = None
            else:
                out[k.strip()] = {}; cur = k.strip()
    return out
