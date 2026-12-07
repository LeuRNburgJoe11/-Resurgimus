"""Centralized configuration with safe defaults.

Values come from (highest precedence first): explicit arguments / CLI flags,
environment variables, then the defaults below. No secrets live here.

Environment variables:
    RESURGIMUS_DB              path to the Relate ``.rl`` file
    RESURGIMUS_KEYS            path to the keystore directory
    RESURGIMUS_GRANT_TTL       default consent lifetime in seconds (0 = no expiry)
    RESURGIMUS_LOG_LEVEL       logging level name (default WARNING)
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path

DEFAULT_DB_PATH = Path("data") / "resurgimus.rl"
DEFAULT_KEYSTORE_DIR = Path("data") / ".keys"
DEFAULT_GRANT_TTL_SECONDS = 0  # grants do not expire unless asked to
DEFAULT_LOG_LEVEL = "WARNING"


@dataclass(frozen=True, slots=True)
class Settings:
    db_path: Path = DEFAULT_DB_PATH
    keystore_dir: Path = DEFAULT_KEYSTORE_DIR
    default_grant_ttl: timedelta | None = None
    log_level: str = DEFAULT_LOG_LEVEL

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)
        ttl_raw = env.get("RESURGIMUS_GRANT_TTL", str(DEFAULT_GRANT_TTL_SECONDS))
        try:
            ttl_seconds = int(ttl_raw)
        except ValueError:
            raise ValueError("RESURGIMUS_GRANT_TTL must be an integer number of seconds") from None
        if ttl_seconds < 0:
            raise ValueError("RESURGIMUS_GRANT_TTL must be >= 0")
        level = env.get("RESURGIMUS_LOG_LEVEL", DEFAULT_LOG_LEVEL).upper()
        if not isinstance(logging.getLevelName(level), int):
            level = DEFAULT_LOG_LEVEL
        return cls(
            db_path=Path(env.get("RESURGIMUS_DB", str(DEFAULT_DB_PATH))),
            keystore_dir=Path(env.get("RESURGIMUS_KEYS", str(DEFAULT_KEYSTORE_DIR))),
            default_grant_ttl=timedelta(seconds=ttl_seconds) if ttl_seconds else None,
            log_level=level,
        )

    def with_overrides(
        self, *, db_path: Path | str | None = None, keystore_dir: Path | str | None = None
    ) -> Settings:
        return replace(
            self,
            db_path=Path(db_path) if db_path is not None else self.db_path,
            keystore_dir=Path(keystore_dir) if keystore_dir is not None else self.keystore_dir,
        )


def configure_logging(level: str) -> None:
    """Configure stderr logging. Application code logs opaque ids only."""
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")
