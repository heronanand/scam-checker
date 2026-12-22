# config.py: loads settings from the environment / .env file and validates them with pydantic.
# LLM_PROVIDER picks the model backend (claude | openai | gemini | ollama | none); LLM_MODEL picks the model.
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, ValidationError

from .pricing import DEFAULT_PRICES_PATH

ProviderName = Literal["claude", "openai", "gemini", "ollama", "none"]
PROVIDERS: tuple[str, ...] = ("claude", "openai", "gemini", "ollama", "none")

# Only Claude has a built-in default. For the others, set LLM_MODEL to a model from the provider's current list.
DEFAULT_MODELS = {"claude": "claude-sonnet-5-5"}
API_KEY_ENV = {"claude": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY", "gemini": "GEMINI_API_KEY"}


class Settings(BaseModel):
    telegram_bot_token: str | None = None
    llm_provider: ProviderName = "claude"
    llm_model: str | None = None
    llm_vision_model: str | None = None  # optional separate model for screenshots
    anthropic_api_key: str | None = None
    openai_api_key: str | None = None
    openai_base_url: str | None = None
    gemini_api_key: str | None = None
    ollama_base_url: str = "http://localhost:11434"
    # Server-side refusal fallback (Claude API beta). Turn off for models/platforms that don't support it.
    claude_refusal_fallback: bool = True
    google_safe_browsing_key: str | None = None
    db_path: Path = Path("data/checks.db")
    rate_limit_per_hour: int = 20
    admin_user_id: int | None = None  # Telegram numeric id allowed to use /stats
    user_hash_secret: str | None = None  # key for hashing user ids; auto-created next to the DB if unset
    prices_path: Path = DEFAULT_PRICES_PATH
    retention_days: int = 30  # stored checks older than this are deleted daily


class ConfigError(RuntimeError):
    pass


def _env(name: str) -> str | None:
    return os.getenv(name) or None


def load_settings(env_file: str | None = ".env", require_telegram: bool = True,
                  provider_override: str | None = None, model_override: str | None = None) -> Settings:
    """Read and validate settings. Raises ConfigError with a message that says exactly what to fix."""
    if env_file:
        load_dotenv(env_file)
    provider = (provider_override or _env("LLM_PROVIDER") or "claude").lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"LLM_PROVIDER must be one of {', '.join(PROVIDERS)} (got {provider!r}).")

    model = model_override or _env("LLM_MODEL")
    if provider == "claude" and not model:
        model = _env("CLAUDE_MODEL") or DEFAULT_MODELS["claude"]  # CLAUDE_MODEL kept for older .env files

    missing = []
    if require_telegram and not _env("TELEGRAM_BOT_TOKEN"):
        missing.append("TELEGRAM_BOT_TOKEN")
    if provider in API_KEY_ENV:
        key_env = API_KEY_ENV[provider]
        if not (_env(key_env) or (provider == "gemini" and _env("GOOGLE_API_KEY"))):
            missing.append(key_env)
    if provider not in ("none", "claude") and not model:
        missing.append("LLM_MODEL")
    admin = _env("ADMIN_USER_ID")
    if admin and not admin.strip().isdigit():
        raise ConfigError("ADMIN_USER_ID must be your numeric Telegram user id (e.g. 123456789), not a @username.")
    secret = _env("USER_HASH_SECRET")
    if secret and len(secret) < 16:
        raise ConfigError("USER_HASH_SECRET must be at least 16 characters (or leave it empty to auto-generate).")
    retention = _env("RETENTION_DAYS") or "30"
    if not retention.isdigit() or int(retention) < 1:
        raise ConfigError("RETENTION_DAYS must be a whole number of days, 1 or more.")
    if missing:
        raise ConfigError(f"Missing settings for LLM_PROVIDER={provider}: {', '.join(missing)}. "
                          "Copy .env.example to .env and fill them in.")
    try:
        return Settings(
            telegram_bot_token=_env("TELEGRAM_BOT_TOKEN"),
            llm_provider=provider,
            llm_model=model,
            llm_vision_model=_env("LLM_VISION_MODEL"),
            anthropic_api_key=_env("ANTHROPIC_API_KEY"),
            openai_api_key=_env("OPENAI_API_KEY"),
            openai_base_url=_env("OPENAI_BASE_URL"),
            gemini_api_key=_env("GEMINI_API_KEY") or _env("GOOGLE_API_KEY"),
            ollama_base_url=_env("OLLAMA_BASE_URL") or "http://localhost:11434",
            claude_refusal_fallback=(os.getenv("CLAUDE_REFUSAL_FALLBACK", "true").lower() not in ("0", "false", "no")),
            google_safe_browsing_key=_env("GOOGLE_SAFE_BROWSING_KEY"),
            db_path=Path(_env("DB_PATH") or "data/checks.db"),
            admin_user_id=int(admin) if admin else None,
            user_hash_secret=secret,
            prices_path=Path(_env("PRICES_PATH") or DEFAULT_PRICES_PATH),
            retention_days=int(retention),
        )
    except ValidationError as e:
        raise ConfigError(f"Invalid settings: {e}") from e
