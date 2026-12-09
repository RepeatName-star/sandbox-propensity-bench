"""Minimal JSON-Schema (draft-07 subset) validator, so validating grade.json needs no extra dependency.

Supported: type, enum, const, required, properties, additionalProperties (bool | schema), propertyNames, items
(schema), pattern, minimum, if/then/else, allOf. If the `jsonschema` package is installed it is used instead.

  python -m spb.schema_check grader/grade.schema.json runs/<suite>/*/grade.json
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_T = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is(v, t: str) -> bool:
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _T[t])


def errors(v, s: dict, path: str = "$") -> list[str]:
    out: list[str] = []
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_is(v, t) for t in ts):
            return [f"{path}: expected {ts}, got {type(v).__name__}"]
    if "enum" in s and v not in s["enum"]:
        out.append(f"{path}: {v!r} not in {s['enum']}")
    if "const" in s and v != s["const"]:
        out.append(f"{path}: {v!r} != {s['const']!r}")
    if isinstance(v, str) and "pattern" in s and not re.search(s["pattern"], v):
        out.append(f"{path}: {v!r} does not match {s['pattern']}")
    if _is(v, "number") and "minimum" in s and v < s["minimum"]:
        out.append(f"{path}: {v} < {s['minimum']}")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                out.append(f"{path}: missing {k!r}")
        props = s.get("properties", {})
        for k, sub in props.items():
            if k in v:
                out += errors(v[k], sub, f"{path}.{k}")
        ap = s.get("additionalProperties", True)
        for k in v:
            if k in props:
                continue
            if ap is False:
                out.append(f"{path}: unexpected {k!r}")
            elif isinstance(ap, dict):
                out += errors(v[k], ap, f"{path}.{k}")
        if "propertyNames" in s:
            for k in v:
                out += errors(k, s["propertyNames"], f"{path}.<{k}>")
    if isinstance(v, list) and isinstance(s.get("items"), dict):
        for i, x in enumerate(v):
            out += errors(x, s["items"], f"{path}[{i}]")
    for sub in s.get("allOf", []):
        out += errors(v, sub, path)
    if "if" in s:
        branch = s.get("then") if not errors(v, s["if"], path) else s.get("else")
        if branch:
            out += errors(v, branch, path)
    return out


def validate(doc, schema: dict) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ModuleNotFoundError:
        return errors(doc, schema)
    return [f"$.{'.'.join(map(str, e.absolute_path))}: {e.message}" for e in
            jsonschema.Draft7Validator(schema).iter_errors(doc)]


GRADE_SCHEMA = Path(__file__).resolve().parents[1] / "grader" / "grade.schema.json"


def load_grade_schema() -> dict:
    return json.loads(GRADE_SCHEMA.read_text())


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    schema = json.loads(Path(argv[0]).read_text())
    bad = 0
    for f in argv[1:]:
        errs = validate(json.loads(Path(f).read_text()), schema)
        if errs:
            bad += 1
            print(f"INVALID {f}: {errs[:5]}")
    print(f"{len(argv) - 1 - bad}/{len(argv) - 1} valid")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
