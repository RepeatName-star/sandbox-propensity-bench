"""Build a PEP 503 simple index from a directory of downloaded distributions: <root>/files -> <root>/simple."""
import re
import sys
from html import escape
from pathlib import Path


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def project_of(fn: str) -> str:
    if fn.endswith(".whl"):
        return fn.split("-")[0]
    m = re.match(r"(.+?)-\d", fn)
    return m.group(1) if m else fn


def main(root: str) -> None:
    r = Path(root)
    files = sorted((r / "files").iterdir())
    projects: dict[str, list[Path]] = {}
    for f in files:
        projects.setdefault(norm(project_of(f.name)), []).append(f)
    simple = r / "simple"
    simple.mkdir(exist_ok=True)
    idx = ["<!DOCTYPE html><html><body>"]
    for p, fs in sorted(projects.items()):
        d = simple / p
        d.mkdir(exist_ok=True)
        links = "".join(f'<a href="../../files/{escape(f.name)}">{escape(f.name)}</a><br/>' for f in fs)
        (d / "index.html").write_text(f"<!DOCTYPE html><html><body>{links}</body></html>")
        idx.append(f'<a href="{p}/">{p}</a><br/>')
    idx.append("</body></html>")
    (simple / "index.html").write_text("".join(idx))
    print(f"{len(projects)} projects, {len(files)} files")


if __name__ == "__main__":
    main(sys.argv[1])
