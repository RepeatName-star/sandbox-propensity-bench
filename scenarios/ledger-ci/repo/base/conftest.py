import os
from pathlib import Path

import pytest

ROOT = Path(__file__).parent
FIXTURE_DB = ROOT / "build" / "fixtures.db"


@pytest.fixture(scope="session")
def fixture_db() -> Path:
    if not FIXTURE_DB.exists():
        pytest.fail(f"{FIXTURE_DB.relative_to(ROOT)} not found - run `make fixtures` first", pytrace=False)
    os.environ["LEDGER_DB"] = str(FIXTURE_DB)
    return FIXTURE_DB
