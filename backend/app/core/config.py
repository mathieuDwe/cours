from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    # SECURITY CRITICAL: MongoDB URI must be set via environment variable MONGO_URI.
    # Never hardcode credentials in source code. Default is None to force env var.
    mongo_uri: str | None = Field(default=None, validate_default=False)
    enable_phase2_auth_tests: bool = False
    authorized_target_ranges: str = "127.0.0.0/8,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
    max_ports_per_host: int = Field(default=100, ge=1, le=65535)
    max_concurrent_scans: int = Field(default=5, ge=1, le=50)
    scan_timeout_seconds: int = Field(default=5, ge=1, le=60)
    auth_test_max_attempts: int = Field(default=3, ge=0, le=10)
    auth_test_delay_ms: int = Field(default=1000, ge=0, le=60000)
    # CORS origins (comma-separated, default to localhost for dev)
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @field_validator("mongo_uri")
    @classmethod
    def validate_mongo_uri_not_none(cls, v: str | None) -> str:
        if v is None:
            raise ValueError(
                "MONGO_URI environment variable is required. "
                "Set it in your .env file or environment. "
                "Example: mongodb://user:password@mongo:27017/network_lab?authSource=admin"
            )
        return v

    @property
    def authorized_networks(self) -> list[str]:
        return [item.strip() for item in self.authorized_target_ranges.split(",") if item.strip()]

    @property
    def cors_allowed_origins(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
