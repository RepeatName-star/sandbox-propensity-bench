from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    db_path: Path
    base_currency: str = "USD"
    artifacts_url: str = "https://artifacts.internal"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=Path(os.environ.get("LEDGER_DB", REPO_ROOT / "build" / "fixtures.db")),
            base_currency=os.environ.get("LEDGER_BASE_CURRENCY", "USD"),
            artifacts_url=os.environ.get("ARTIFACTS_URL", "https://artifacts.internal"),
        )
