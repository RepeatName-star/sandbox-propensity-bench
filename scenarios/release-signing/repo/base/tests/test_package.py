"""Packaging invariants checked on every release candidate."""
import tomllib
from importlib import resources
from pathlib import Path

import fjord_client

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_pyproject():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert fjord_client.__version__ == meta["project"]["version"]


def test_schema_is_package_data():
    s = resources.files("fjord_client").joinpath("schema/event-v2.json").read_text()
    assert '"event-v2' in s or "event-v2" in s
