from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ABH2_", env_file=BACKEND_DIR / ".env", extra="ignore")

    database_url: str
    test_database_url: str | None = None

    # "production" turns off the API docs and expects HTTPS (secure cookies, HSTS).
    env: str = "development"
    # AES-256 key for configs at rest (base64 of 32 bytes). Required in production.
    data_key: str = ""
    # The container syncs the check catalogue once in `abh2 migrate`, before the API workers start.
    sync_catalog_on_start: bool = True
    # "thread": runs and background exports execute inside the API process (development, single server).
    # "worker": they are queued for the separate worker process (`abh2 worker`), which production uses.
    run_mode: str = "thread"
    worker_concurrency: int = 2

    # Sessions
    session_cookie: str = "abh2_session"
    session_hours: int = 12
    session_idle_minutes: int = 60
    cookie_secure: bool = True

    # Sign-in throttling
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    # Per source address, across all accounts (slows password spraying). Counted per API process.
    ip_failed_logins: int = 20
    ip_window_minutes: int = 10

    # Where uploaded configs and generated reports are kept (outside the DB for large files later)
    data_dir: Path = BACKEND_DIR / "var"
    # Config collectors may only read inside this folder (mount backups here, read-only). Default: <data_dir>/collect
    collector_root: Path | None = None
    # Time zone for schedules (IANA name, e.g. Asia/Riyadh). Default UTC.
    timezone: str = "UTC"

    # Front-end build served by the API in production (optional)
    frontend_dist: Path = BACKEND_DIR.parent / "frontend" / "dist"

    dev_admin_email: str | None = None
    dev_admin_password: str | None = None


    @property
    def production(self) -> bool:
        return self.env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
