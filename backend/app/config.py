"""TRACE application configuration."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "TRACE"
    app_version: str = "1.0.0"
    app_env: str = "development"
    debug: bool = False
    demo_mode: bool = True

    secret_key: str = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(48)
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 720

    data_dir: str = str(DEFAULT_DATA_DIR)
    evidence_dir: str = str(DEFAULT_DATA_DIR / "evidence")
    reports_dir: str = str(DEFAULT_DATA_DIR / "reports")
    database_url: str = f"sqlite:///{(DEFAULT_DATA_DIR / 'trace.db').as_posix()}"

    max_upload_mb: int = 250
    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://localhost:4173,http://127.0.0.1:5173"

    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"

    redis_url: str = "redis://localhost:6379/0"
    rate_limit_requests_per_minute: int = 240
    allow_external_threat_intel: bool = False

    def ensure_directories(self) -> None:
        for path_str in (self.data_dir, self.evidence_dir, self.reports_dir):
            Path(path_str).mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = Path(self.database_url.replace("sqlite:///", "", 1))
            if db_path.parent:
                db_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


# Keep a stable dev secret file inside data/ so JWT tokens survive restarts in local dev
# without hardcoding any secret in source code.
def _load_or_create_dev_secret() -> str:
    env_secret = os.environ.get("SECRET_KEY")
    if env_secret and env_secret != "change-this-in-production-use-a-long-random-secret-key":
        return env_secret
    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = DEFAULT_DATA_DIR / ".jwt_secret"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated


settings = Settings()
if not os.environ.get("SECRET_KEY"):
    settings.secret_key = _load_or_create_dev_secret()
settings.ensure_directories()
