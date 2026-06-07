from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # ── AI ────────────────────────────────────────────────────────
    gemini_api_key: str = ""
    gemini_model: str = "gemini-1.5-flash"
    llm_timeout_seconds: float = 10.0

    # ── Database ──────────────────────────────────────────────────
    database_url: str = "sqlite:///./securast.db"

    # ── Auth (JWT) ────────────────────────────────────────────────
    secret_key: str = "change-me-in-production"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60 * 24  # 24 hours

    # ── Upload limits ─────────────────────────────────────────────
    max_upload_bytes: int = 2 * 1024 * 1024  # 2 MB
    allowed_extensions: list[str] = [".py", ".js", ".ts", ".go"]

    # ── CORS ──────────────────────────────────────────────────────
    cors_origins: list[str] = ["http://localhost:5173"]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache
def get_settings() -> Settings:
    return Settings()
