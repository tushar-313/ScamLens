from __future__ import annotations

import asyncio
from typing import Dict, List

from fastapi import FastAPI, HTTPException
from starlette.concurrency import run_in_threadpool

from .request_limits import RequestLimitMiddleware
from .config import read_config
from .detectors import analyze_content
from .forensics import FORENSICS_AVAILABLE
from .llm_enricher import enrich_with_llm
from .samples import DEMO_SAMPLES
from .schemas import AnalyzeRequest, AnalyzeResponse

analysis_slots = asyncio.Semaphore(2)

app = FastAPI(title="AEGIS TRUST AI Engine", version="0.2.0")
app.add_middleware(RequestLimitMiddleware)


@app.get("/health")
def health() -> Dict[str, object]:
    cfg = read_config()
    return {
        "status": "ok",
        "service": "ai-engine",
        "version": "0.2.0",
        "forensicsEnabled": FORENSICS_AVAILABLE,
        "llmEnabled": cfg.llm_provider is not None,
        "llmProvider": cfg.llm_provider,
    }


@app.get("/samples")
def samples() -> Dict[str, List[Dict[str, str]]]:
    return {"samples": DEMO_SAMPLES}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(payload: AnalyzeRequest) -> AnalyzeResponse:
    has_any = bool(
        (payload.text and payload.text.strip())
        or (payload.url and payload.url.strip())
        or payload.url_signals
        or payload.media_signal
        or (payload.media and payload.media.base64_data)
    )
    if not has_any:
        raise HTTPException(
            status_code=400,
            detail="Provide text, a URL, or an image to analyze.",
        )
    cfg = read_config()
    if analysis_slots.locked():
        raise HTTPException(status_code=503, detail="Analysis capacity reached. Please retry.")
    async with analysis_slots:
        baseline = await run_in_threadpool(analyze_content, payload, max_image_bytes=cfg.max_image_bytes)
        if payload.media and FORENSICS_AVAILABLE and not baseline.media_forensics.analyzed:
            raise HTTPException(status_code=400, detail="Invalid or unsupported image; use PNG, JPEG, WebP, or GIF up to 5 MB and 16 megapixels.")
        return await enrich_with_llm(payload, baseline, cfg)
