from __future__ import annotations

import base64
import io
from typing import List, Optional, Tuple

from .schemas import EvidenceItem, MediaForensicsResult, MediaPayload, MediaSignal

try:
    import numpy as np
    from PIL import Image, ImageChops, ImageEnhance, ImageOps

    FORENSICS_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency guard
    np = None  # type: ignore[assignment]
    Image = None  # type: ignore[assignment]
    ImageChops = None  # type: ignore[assignment]
    ImageEnhance = None  # type: ignore[assignment]
    ImageOps = None  # type: ignore[assignment]
    FORENSICS_AVAILABLE = False

AI_EDITOR_KEYWORDS = (
    "midjourney",
    "stable diffusion",
    "dall-e",
    "dalle",
    "firefly",
    "synthid",
    "imagen",
    "flux",
    "comfyui",
    "automatic1111",
    "leonardo",
    "runway",
    "kling",
)
MANIPULATION_KEYWORDS = (
    "photoshop",
    "gimp",
    "affinity",
    "lightroom",
    "canva",
    "picsart",
    "snapseed",
    "facetune",
    "paint.net",
    "remove.bg",
    "pixlr",
    "figma",
)


def _strip_data_url(raw: str) -> str:
    if "," in raw and raw.lstrip().startswith("data:"):
        return raw.split(",", 1)[1].strip()
    return raw.strip()


def _extract_pillow_exif(image: "Image.Image") -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], Optional[str], bool]:
    make = model = software = dt_orig = dt_mod = None
    has_exif = False
    try:
        exif = image.getexif()
        if exif and len(exif) > 0:
            has_exif = True
            make = _clean_str(exif.get(271))
            model = _clean_str(exif.get(272))
            software = _clean_str(exif.get(305))
            dt_mod = _clean_str(exif.get(306))
            dt_orig = _clean_str(exif.get(36867) or exif.get_ifd(34665).get(36867))
    except Exception:
        pass

    # Inspect PNG/text info chunks for AI prompts / generator software tags
    if not software and hasattr(image, "info") and isinstance(image.info, dict):
        for key in ("Software", "software", "parameters", "Comment", "Description", "Source"):
            value = image.info.get(key)
            if isinstance(value, str) and value.strip():
                software = _clean_str(f"{key}: {value}" if key == "parameters" else value)
                break
    return make, model, software, dt_orig, dt_mod, has_exif


def _clean_str(value: object) -> Optional[str]:
    if value is None:
        return None
    text = str(value).replace("\x00", "").strip()
    if not text:
        return None
    return text[:180]


def _run_ela(image: "Image.Image") -> Tuple[float, float, int, float, str, Optional[str]]:
    rgb = ImageOps.exif_transpose(image).convert("RGB")
    max_dim = 1024
    if max(rgb.size) > max_dim:
        rgb.thumbnail((max_dim, max_dim))

    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=90)
    buf.seek(0)
    resaved = Image.open(buf).convert("RGB")

    diff = ImageChops.difference(rgb, resaved)
    arr = np.asarray(diff, dtype=np.float32)
    per_pixel = arr.mean(axis=2)
    ela_mean = float(per_pixel.mean())
    ela_std = float(per_pixel.std())
    ela_max = int(per_pixel.max())
    # Pixels whose compression residual stands sharply above the image baseline
    threshold = max(18.0, ela_mean + 3.0 * ela_std)
    high_energy_ratio = float((per_pixel > threshold).mean())

    # Build a small PNG preview heatmap scaled for visibility
    scale = 12.0 if ela_max < 25 else min(22.0, 230.0 / max(1.0, float(ela_max)))
    preview = ImageEnhance.Brightness(diff).enhance(scale)
    preview.thumbnail((520, 520))
    out = io.BytesIO()
    preview.save(out, format="PNG", optimize=True)
    preview_b64 = base64.b64encode(out.getvalue()).decode("ascii")
    data_url = f"data:image/png;base64,{preview_b64}"

    if high_energy_ratio >= 0.045 or (ela_std >= 7.5 and ela_max >= 80):
        assessment = (
            "Localized compression-residual spikes detected; consistent with edited, "
            "spliced, or composited regions (not standalone proof of manipulation)."
        )
    elif ela_mean <= 2.2 and ela_std <= 2.4:
        assessment = (
            "Very uniform low error residuals; typical of clean screenshots, synthetic "
            "exports, or heavily re-compressed social-media images."
        )
    else:
        assessment = (
            "Moderate compression variation across the image; no strong isolated splice "
            "signature stood out in ELA alone."
        )
    return (
        round(ela_mean, 2),
        round(ela_std, 2),
        ela_max,
        round(high_energy_ratio, 4),
        assessment,
        data_url,
    )


def analyze_media(
    media_signal: Optional[MediaSignal],
    media_payload: Optional[MediaPayload],
    max_image_bytes: int,
) -> Tuple[int, List[EvidenceItem], MediaForensicsResult, Optional[MediaSignal], List[str]]:
    evidence: List[EvidenceItem] = []
    uncertain_notes: List[str] = []
    forensics = MediaForensicsResult()
    score = 0

    merged = media_signal.model_copy(deep=True) if media_signal else None

    if media_payload and media_payload.base64_data:
        if not FORENSICS_AVAILABLE:
            forensics.notes.append("Pillow/NumPy forensics libraries are unavailable on this runtime.")
            uncertain_notes.append("Image pixel-level Error Level Analysis could not run.")
        else:
            try:
                raw_bytes = base64.b64decode(_strip_data_url(media_payload.base64_data), validate=True)
                if len(raw_bytes) > max_image_bytes:
                    forensics.notes.append("Image exceeded the 5 MB forensic inspection limit.")
                else:
                    image = Image.open(io.BytesIO(raw_bytes), formats=["JPEG", "PNG", "WEBP", "GIF"])
                    if image.format not in {"JPEG", "PNG", "WEBP", "GIF"}:
                        raise ValueError("Unsupported image format")
                    if image.width * image.height > 16_000_000:
                        raise ValueError("Image exceeds 16 megapixels")
                    image.load()
                    forensics.analyzed = True
                    forensics.format = image.format
                    forensics.dimensions = f"{image.size[0]}×{image.size[1]}"

                    make, model, software, dt_orig, dt_mod, has_exif = _extract_pillow_exif(image)
                    if merged is None:
                        merged = MediaSignal(
                            file_name=media_payload.file_name,
                            declared_mime=media_payload.mime_type,
                            byte_size=len(raw_bytes),
                        )
                    merged.width = merged.width or image.size[0]
                    merged.height = merged.height or image.size[1]
                    merged.camera_make = merged.camera_make or make
                    merged.camera_model = merged.camera_model or model
                    merged.software = merged.software or software
                    merged.datetime_original = merged.datetime_original or dt_orig
                    merged.datetime_modified = merged.datetime_modified or dt_mod
                    merged.has_exif = merged.has_exif or has_exif

                    # Check text chunks for AI/editor markers if gateway didn't catch them
                    if software:
                        low_sw = software.lower()
                        for kw in AI_EDITOR_KEYWORDS:
                            if kw in low_sw and kw not in merged.ai_markers:
                                merged.ai_markers.append(kw)
                        for kw in MANIPULATION_KEYWORDS:
                            if kw in low_sw and kw not in merged.editor_markers:
                                merged.editor_markers.append(kw)

                    ela_mean, ela_std, ela_max, hi_ratio, assessment, preview_url = _run_ela(image)
                    forensics.ela_performed = True
                    forensics.ela_mean = ela_mean
                    forensics.ela_std = ela_std
                    forensics.ela_max = ela_max
                    forensics.high_energy_ratio = hi_ratio
                    forensics.ela_assessment = assessment
                    forensics.ela_preview_data_url = preview_url
                    forensics.notes.append(
                        f"ELA computed on {forensics.dimensions} {image.format or 'image'} (mean={ela_mean}, std={ela_std}, max={ela_max})."
                    )

                    if image.format == "JPEG" and hi_ratio >= 0.045:
                        score += 22
                        evidence.append(
                            EvidenceItem(
                                id="media-ela-spike",
                                category="media",
                                status="observed",
                                severity="medium",
                                title="Elevated compression-residual anomaly (ELA)",
                                detail=f"{hi_ratio * 100:.1f}% of pixels exceeded the baseline JPEG residual threshold. This can indicate localized editing, overlaid text, or re-saved regions.",
                                source="Image Forensics · ELA",
                                weight=22,
                            )
                        )
                    elif hi_ratio >= 0.06:
                        score += 14
                        evidence.append(
                            EvidenceItem(
                                id="media-ela-overlay",
                                category="media",
                                status="unverified",
                                severity="low",
                                title="High-contrast edges in ELA residual map",
                                detail="Lossless screenshots and UI text naturally create sharper ELA edges; inspect the highlighted areas manually rather than assuming forgery.",
                                source="Image Forensics · ELA",
                                weight=14,
                            )
                        )
                    else:
                        evidence.append(
                            EvidenceItem(
                                id="media-ela-inconclusive",
                                category="media",
                                status="unverified",
                                severity="info",
                                title="ELA alone cannot prove authenticity",
                                detail="No stark isolated splice cluster dominated ELA, but modern generative edits and social-media re-compression routinely hide compression clues.",
                                source="Image Forensics · ELA",
                                weight=0,
                            )
                        )
                    uncertain_notes.append(
                        "Error Level Analysis flags re-compression differences, not intent; screenshots and social-media re-uploads can create false positives or erase real edits."
                    )
            except Exception:
                forensics.notes.append("Could not decode image bytes for pixel forensics.")
                uncertain_notes.append("Uploaded media could not be fully decoded; only basic metadata was reviewed.")

    if merged:
        if merged.mime_mismatch:
            score += 32
            evidence.append(
                EvidenceItem(
                    id="media-mime-mismatch",
                    category="media",
                    status="observed",
                    severity="high",
                    title="File extension/MIME mismatch",
                    detail=f"Declared as {merged.declared_mime or 'unknown'}, but magic bytes matched {merged.detected_mime or 'unknown'}. Renamed files can disguise payloads or tampered media.",
                    source="Gateway Media Inspector",
                    weight=32,
                )
            )

        if merged.ai_markers:
            score += 36
            evidence.append(
                EvidenceItem(
                    id="media-ai-marker",
                    category="media",
                    status="observed",
                    severity="high",
                    title="Generative-AI metadata marker present",
                    detail=f"Embedded metadata referenced AI-generation tooling/provenance markers: {', '.join(merged.ai_markers)}.",
                    source="EXIF / XMP / PNG Metadata",
                    excerpt=merged.software,
                    weight=36,
                )
            )

        if merged.editor_markers:
            score += 20
            evidence.append(
                EvidenceItem(
                    id="media-editor-marker",
                    category="media",
                    status="observed",
                    severity="medium",
                    title="Image editing software tag detected",
                    detail=f"Metadata lists editing software ({', '.join(merged.editor_markers)}). Editing does not prove deception, and an unsigned tag does not prove modification or authenticity.",
                    source="EXIF / XMP Metadata",
                    excerpt=merged.software,
                    weight=20,
                )
            )

        if merged.datetime_original and merged.datetime_modified and merged.datetime_original != merged.datetime_modified:
            score += 12
            evidence.append(
                EvidenceItem(
                    id="media-timestamp-drift",
                    category="media",
                    status="observed",
                    severity="low",
                    title="Capture and modification timestamps differ",
                    detail=f"Original: {merged.datetime_original} vs. Modified: {merged.datetime_modified}. Confirm whether the file was cropped, exported, or altered.",
                    source="EXIF Timestamps",
                    weight=12,
                )
            )

        if not merged.has_exif and not merged.camera_make and not merged.camera_model:
            evidence.append(
                EvidenceItem(
                    id="media-missing-exif",
                    category="media",
                    status="unverified",
                    severity="low",
                    title="Camera EXIF provenance is missing",
                    detail="Most messaging apps (WhatsApp, X, Instagram) strip EXIF automatically, so missing camera data prevents provenance verification rather than proving forgery.",
                    source="EXIF / Metadata Inspector",
                    weight=0,
                )
            )
            uncertain_notes.append(
                "No camera EXIF provenance metadata was present (common for screenshots and forwarded social media images)."
            )

        for flag in merged.metadata_flags:
            if flag not in ("missing_exif", "mime_mismatch"):
                forensics.notes.append(flag)

    return min(100, score), evidence, forensics, merged, uncertain_notes
