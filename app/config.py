from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    ENV: Literal["development", "production"] = "development"
    APP_NAME: str = "MCP Guard"
    SECRET_KEY: str
    DATABASE_URL: str = "sqlite:///./mcp_guard.db"
    LEGAL_ENTITY_NAME: str = "MCP Guard (Draft — Update Before Launch)"
    LEGAL_ICE: str = "PENDING_REGISTRATION"
    LEGAL_ADDRESS: str = "Rabat, Morocco"
    LEGAL_CONTACT_EMAIL: str = "privacy@example.com"
    CNDP_DECLARATION_NUM: str = "PENDING_CNDP_FILING"
    HOSTING_PROVIDER: str = "Local Development"

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        if len(v) < 32 or v.startswith("REPLACE_"):
            raise ValueError(
                "SECRET_KEY must be a strong random string of at least 32 characters."
            )
        return v


settings = Settings()  # type: ignore[call-arg]