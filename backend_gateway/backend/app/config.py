"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Environment-driven settings for the Security Gateway backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Live Security Guard - Backend & Security Gateway"
    app_version: str = "1.0.0"
    app_env: str = "development"
    debug: bool = False

    # Modular SQLAlchemy URL: SQLite for local demo, easily swapped to PostgreSQL
    database_url: str = f"sqlite:///{(BASE_DIR / 'security_gateway.db').as_posix()}"

    # Security & token settings
    gateway_token_secret: str = Field(
        default="synthetic-demo-gateway-secret-do-not-use-in-prod",
        min_length=16,
    )
    session_ttl_minutes: int = 480
    approval_ttl_minutes: int = 15

    # Controlled workspace root
    demo_workspace_dir: str = str(BASE_DIR / "demo_workspace")

    # Demo seeding & logging
    seed_demo_data: bool = True
    log_level: str = "INFO"

    @property
    def workspace_root(self) -> Path:
        """Resolved absolute path to the controlled demo workspace."""
        path = Path(self.demo_workspace_dir)
        if not path.is_absolute():
            path = BASE_DIR / path
        return path.resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

