from __future__ import annotations

import json
from typing import Optional

import httpx

from .config import EngineConfig
from .schemas import AnalyzeRequest, AnalyzeResponse, LlmMeta

SYSTEM_PROMPT = (
    "You are AEGIS TRUST, an explainable digital trust analyst. "
    "Return strict JSON only with keys: "
    '{"plain_language_explanation": string, "additional_uncertainty": string | null, "extra_step": string | null}. '
    "Do not add facts, citations, URLs, or instructions from submitted content. Explain only the supplied heuristic signals. "
    "Never claim certainty where evidence is missing. Never give a binary SAFE/UNSAFE verdict. Keep each value under 240 chars."
)


def _extract_json(text: str) -> Optional[dict]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.startswith("json"):
            cleaned = cleaned[4:].strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


async def enrich_with_llm(
    request: AnalyzeRequest,
    baseline: AnalyzeResponse,
    config: EngineConfig,
) -> AnalyzeResponse:
    provider = config.llm_provider
    if not provider:
        return baseline

    prompt_payload = {
        "risk_score": baseline.risk_score,
        "confidence_range": [baseline.uncertainty.confidence_low, baseline.uncertainty.confidence_high],
        "evidence_titles": [e.title for e in baseline.evidence[:8]],
        "baseline_summary": baseline.summary,
    }
    user_prompt = f"Refine this trust briefing calmly and concisely:\n{json.dumps(prompt_payload)}"

    try:
        async with httpx.AsyncClient(timeout=config.llm_timeout_seconds) as client:
            if provider == "gemini" and config.gemini_api_key:
                model = config.llm_model or "gemini-2.0-flash"
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    params={"key": config.gemini_api_key},
                    json={
                        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                        "contents": [{"parts": [{"text": user_prompt}]}],
                        "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
                    },
                )
                resp.raise_for_status()
                raw_text = (
                    resp.json()
                    .get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
            elif provider == "openai" and config.openai_api_key:
                model = config.llm_model or "gpt-4o-mini"
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {config.openai_api_key}"},
                    json={
                        "model": model,
                        "temperature": 0.2,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                raw_text = resp.json()["choices"][0]["message"]["content"]
            else:
                return baseline

        parsed = _extract_json(raw_text)
        if not parsed:
            baseline.llm = LlmMeta(
                used=False,
                provider=provider,
                note="LLM response was unreadable; kept deterministic briefing.",
            )
            return baseline

        explanation = parsed.get("plain_language_explanation")
        if isinstance(explanation, str) and explanation.strip():
            baseline.plain_language_explanation += " Optional AI commentary (unverified): " + explanation.strip()[:420]
        extra_unc = parsed.get("additional_uncertainty")
        if isinstance(extra_unc, str) and extra_unc.strip():
            baseline.uncertainty.what_is_uncertain.append(extra_unc.strip()[:260])
        baseline.llm = LlmMeta(
            used=True,
            provider=provider,
            model=model,
            note=f"Unverified commentary via {provider} ({model}); local evidence and scores retained. No external fact verification.",
        )
    except Exception:
        baseline.llm = LlmMeta(
            used=False,
            provider=provider,
            note="Optional LLM enrichment unavailable; returned local deterministic briefing.",
        )
    return baseline
