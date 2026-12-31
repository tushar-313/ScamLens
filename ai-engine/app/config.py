from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class EngineConfig:
    gemini_api_key: Optional[str]
    openai_api_key: Optional[str]
    llm_model: Optional[str]
    llm_timeout_seconds: float
    max_image_bytes: int
    groq_api_key: Optional[str] = None
    groq_model: str = "openai/gpt-oss-120b"
    gemini_model: str = "gemini-3.5-flash-lite"

    @property
    def llm_provider(self) -> Optional[str]:
        if self.groq_api_key:
            return "groq"
        if self.gemini_api_key:
            return "gemini"
        if self.openai_api_key:
            return "openai"
        return None


def read_config() -> EngineConfig:
    # Local development uses an ignored .env file; deployed services supply
    # values through their process environment instead.
    local_env: dict[str, str] = {}
    env_path = Path(__file__).resolve().parents[1] / ".env"
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                local_env[key.strip()] = value.strip().strip('"').strip("'")

    def setting(name: str, default: str = "") -> str:
        return os.getenv(name, local_env.get(name, default)).strip()

    gemini = setting("GEMINI_API_KEY") or None
    openai = setting("OPENAI_API_KEY") or None
    model = setting("LLM_MODEL") or None
    timeout_raw = setting("LLM_TIMEOUT_SECONDS", "8")
    try:
        timeout = max(2.0, min(20.0, float(timeout_raw)))
    except ValueError:
        timeout = 8.0
    return EngineConfig(
        gemini_api_key=gemini,
        openai_api_key=openai,
        llm_model=model,
        llm_timeout_seconds=timeout,
        max_image_bytes=5 * 1024 * 1024,
        groq_api_key=setting("GROQ_API_KEY") or None,
        groq_model=setting("GPT_OSS_MODEL") or "openai/gpt-oss-120b",
        gemini_model=setting("GEMINI_MODEL") or "gemini-3.5-flash-lite",
    )
