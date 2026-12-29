from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class EngineConfig:
    gemini_api_key: Optional[str]
    openai_api_key: Optional[str]
    llm_model: Optional[str]
    llm_timeout_seconds: float
    max_image_bytes: int

    @property
    def llm_provider(self) -> Optional[str]:
        if self.gemini_api_key:
            return "gemini"
        if self.openai_api_key:
            return "openai"
        return None


def read_config() -> EngineConfig:
    gemini = os.getenv("GEMINI_API_KEY", "").strip() or None
    openai = os.getenv("OPENAI_API_KEY", "").strip() or None
    model = os.getenv("LLM_MODEL", "").strip() or None
    timeout_raw = os.getenv("LLM_TIMEOUT_SECONDS", "8").strip()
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
    )
