from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development")
    database_url: str = Field(
        default="postgresql://cra_user:cra_secret@localhost:5435/cra_gateway"
    )
    redis_url: str = Field(default="redis://localhost:6380/0")
    upstream_base_url: str = Field(default="http://localhost:8090")
    gateway_signing_secret: str = Field(default="dev-signing-secret-change-in-prod")
    admin_api_key: str = Field(default="dev-admin-key-change-in-prod")
    default_token_ttl_seconds: int = Field(default=900, ge=30, le=86400)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()