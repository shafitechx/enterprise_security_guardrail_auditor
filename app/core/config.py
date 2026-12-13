"""Environment-driven configuration (pydantic-settings). Values come from the environment or a local .env file."""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_MAX_UPLOAD_BYTES = 1_048_576  # 1 MiB (decision D17)
MAX_UPLOAD_BYTES_CEILING = 10_485_760  # 10 MiB (decision D26)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = Field(default="sqlite:///./guardrail.db", alias="DATABASE_URL")
    # None means "not set in the environment" → the stored SystemSetting (seeded to 1 MiB) applies.
    max_upload_bytes: int | None = Field(default=None, alias="MAX_UPLOAD_BYTES", ge=1, le=MAX_UPLOAD_BYTES_CEILING)
    api_base_url: str = Field(default="http://127.0.0.1:8000", alias="API_BASE_URL")
    api_host: str = Field(default="127.0.0.1", alias="API_HOST")
    api_port: int = Field(default=8000, alias="API_PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
