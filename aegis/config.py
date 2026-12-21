"""Runtime settings, read from environment variables with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_path: Path
    controls_path: Path
    exceptions_path: Path
    cookie_secure: bool
    bootstrap_admin_user: str
    bootstrap_admin_password: str
    max_upload_bytes: int = 5 * 1024 * 1024

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=Path(os.environ.get("AEGIS_DB_PATH", PROJECT_ROOT / "data" / "aegis.sqlite3")),
            controls_path=Path(
                os.environ.get("AEGIS_CONTROLS_PATH", PROJECT_ROOT / "controls" / "controls.yaml")
            ),
            exceptions_path=Path(
                os.environ.get("AEGIS_EXCEPTIONS_PATH", PROJECT_ROOT / "policy" / "exceptions.yaml")
            ),
            cookie_secure=_env_bool("AEGIS_COOKIE_SECURE", False),
            bootstrap_admin_user=os.environ.get("AEGIS_BOOTSTRAP_ADMIN_USER", "admin"),
            bootstrap_admin_password=os.environ.get("AEGIS_BOOTSTRAP_ADMIN_PASSWORD", ""),
        )
