"""Application configuration loaded from environment variables and .env file."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_PATH = Path(".env")
_LAST_ENV_MTIME: float | None = None
_DEFAULT_RUNTIME_SECRET = secrets.token_urlsafe(32)


def refresh_dotenv_if_changed() -> bool:
    """Reload .env with override=True whenever the file changes on disk."""
    global _LAST_ENV_MTIME
    try:
        mtime = _ENV_PATH.stat().st_mtime if _ENV_PATH.exists() else None
    except OSError:
        mtime = None

    if mtime != _LAST_ENV_MTIME:
        _LAST_ENV_MTIME = mtime
        if mtime is not None:
            load_dotenv(dotenv_path=_ENV_PATH, override=True)
        get_settings.cache_clear()
        return True
    return False


load_dotenv(override=False)


class Settings(BaseSettings):
    """Runtime settings for Email Agent."""

    model_config = SettingsConfigDict(
        env_prefix="EMAIL_AGENT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # --- LLM providers ---
    model: str = "google_genai:gemini-3.5-flash-lite"
    fallback_model: str = "groq:openai/gpt-oss-120b"

    # --- Demo account ---
    email_address: str = "julie@example.com"
    password: str = "password123"

    # --- Server-wide mailbox backend ---
    # "mock"      : private per-user sandbox (users may still connect their own mailbox)
    # "imap_smtp" : a single operator-configured mailbox (IMAP or POP3 + SMTP)
    backend: Literal["mock", "imap_smtp"] = "mock"
    incoming_protocol: Literal["imap", "pop3"] = "imap"
    imap_host: str = "imap.gmail.com"
    imap_port: int = 993
    imap_security: Literal["ssl", "starttls"] = "ssl"
    pop3_host: str = "pop.gmail.com"
    pop3_port: int = 995
    pop3_security: Literal["ssl", "starttls"] = "ssl"
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_security: Literal["ssl", "starttls"] = "starttls"
    smtp_use_tls: bool = True  # legacy flag kept for backwards compatibility

    # --- Google Sign-In ---
    google_client_id: str = Field(
        default="",
        validation_alias=AliasChoices("GOOGLE_CLIENT_ID", "EMAIL_AGENT_GOOGLE_CLIENT_ID"),
    )
    google_client_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "GOOGLE_CLIENT_SECRET", "EMAIL_AGENT_GOOGLE_CLIENT_SECRET"
        ),
    )
    google_gmail_scopes: bool = True

    # Signs short-lived bearer session tokens (no cookies are ever set).
    # A random value is generated per process when unset, so all sessions end on restart.
    session_secret: str = _DEFAULT_RUNTIME_SECRET

    # --- Privacy & persistence ---
    # ":memory:" (default) keeps conversations only in RAM and erases them on restart.
    checkpoint_db: str = ":memory:"
    # Allow email/password sign-up (accounts are stored as salted PBKDF2 hashes only).
    allow_registration: bool = True

    # --- Legal / operator details rendered into /privacy, /cookies and /terms ---
    operator_name: str = "Autonomous Email Agent (Self-Hosted Instance)"
    operator_address: str = "Self-hosted local or cloud deployment"
    contact_email: str = "See repository maintainer contact"
    grievance_officer: str = "Instance Administrator"
    grievance_email: str = "See repository maintainer contact"
    jurisdiction: str = "Applicable local jurisdiction"
    legal_effective_date: str = "12 December 2026"
    min_user_age: int = 18

    # --- Server ---
    host: str = "0.0.0.0"
    port: int = 8000
    cors_origins: list[str] = Field(default_factory=list)
    enable_api_docs: bool = True


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
