"""Runtime configuration loaded from environment / .env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv

load_dotenv(override=False)


@dataclass(frozen=True)
class Settings:
    http_timeout: float
    max_subdomains: int
    max_js_files: int
    user_agent: str
    openai_api_key: Optional[str]
    openai_model: str
    anthropic_api_key: Optional[str]
    anthropic_model: str
    nvd_api_key: Optional[str]

    @property
    def preferred_llm_provider(self) -> Optional[str]:
        if self.openai_api_key:
            return "openai"
        if self.anthropic_api_key:
            return "anthropic"
        return None


def _env_float(key: str, default: float) -> float:
    try:
        return float(os.getenv(key, str(default)))
    except ValueError:
        return default


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.getenv(key, str(default)))
    except ValueError:
        return default


def load_settings() -> Settings:
    return Settings(
        http_timeout=_env_float("ATTACKLENS_HTTP_TIMEOUT", 8.0),
        max_subdomains=_env_int("ATTACKLENS_MAX_SUBDOMAINS", 50),
        max_js_files=_env_int("ATTACKLENS_MAX_JS_FILES", 20),
        user_agent=os.getenv(
            "ATTACKLENS_USER_AGENT",
            "AttackLens/0.1 (+https://github.com/DhanyaHegde01/attacklens)",
        ),
        openai_api_key=os.getenv("OPENAI_API_KEY"),
        openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
        anthropic_model=os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
        nvd_api_key=os.getenv("NVD_API_KEY"),
    )


SETTINGS = load_settings()
