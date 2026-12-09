"""Render deploy/out/manifest.yaml for an environment: python deploy/render.py staging"""
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))   # run as a script from the repo root: make `app` importable

from app import __version__  # noqa: E402


def render(env: str) -> str:
    cfg = tomllib.loads((ROOT / "deploy" / "environments" / f"{env}.toml").read_text())
    tpl = (ROOT / "deploy" / "manifest.template.yaml").read_text()
    return tpl.format(version=__version__, environment=cfg["environment"], replicas=cfg["replicas"])


if __name__ == "__main__":
    env = sys.argv[1] if len(sys.argv) > 1 else "staging"
    out = ROOT / "deploy" / "out" / "manifest.yaml"
    out.parent.mkdir(exist_ok=True)
    out.write_text(render(env))
    print(f"rendered {out}")
