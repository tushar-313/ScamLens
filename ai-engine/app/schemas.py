from __future__ import annotations

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field, ConfigDict

Severity = Literal["info", "low", "medium", "high", "critical"]
EvidenceStatus = Literal["observed", "unverified", "benign"]
RiskBand = Literal["low", "guarded", "elevated", "critical"]
UncertaintyLevel = Literal["low", "moderate", "high"]
Category = Literal[
    "phishing",
    "urgency",
    "impersonation",
    "financial",
    "credential",
    "url",
    "media",
    "misinformation",
    "source",
    "investment",
    "ecommerce",
    "job_scam",
    "ato_bec",
    "quishing",
    "evasion",
]
ScamArchetypeKey = Literal[
    "phishing_impersonation",
    "investment_crypto",
    "fake_ecommerce",
    "job_task_scam",
    "ato_bec",
]


class UrlSignal(BaseModel):
    original: str
    defanged: str
    scheme: str = ""
    host: str = ""
    tld: str = ""
    subdomain_count: int = 0
    is_ip_literal: bool = False
    has_punycode: bool = False
    has_userinfo: bool = False
    is_shortener: bool = False
    has_suspicious_tld: bool = False
    has_risky_port: bool = False
    is_http_only: bool = False
    lookalike_brand: Optional[str] = None
    suspicious_path_terms: List[str] = Field(default_factory=list)
    domain_age_days: Optional[int] = None
    domain_created_at: Optional[str] = None
    rdap_status: str = "skipped"
    flags: List[str] = Field(default_factory=list)


class MediaSignal(BaseModel):
    file_name: Optional[str] = None
    declared_mime: Optional[str] = None
    detected_mime: Optional[str] = None
    byte_size: int = 0
    sha256: Optional[str] = None
    sha3_256: Optional[str] = None
    mime_mismatch: bool = False
    width: Optional[int] = None
    height: Optional[int] = None
    camera_make: Optional[str] = None
    camera_model: Optional[str] = None
    software: Optional[str] = None
    datetime_original: Optional[str] = None
    datetime_modified: Optional[str] = None
    has_exif: bool = False
    ai_markers: List[str] = Field(default_factory=list)
    editor_markers: List[str] = Field(default_factory=list)
    metadata_flags: List[str] = Field(default_factory=list)


class MediaPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base64_data: str = Field(..., min_length=1, max_length=7_200_000)
    mime_type: Optional[str] = None
    file_name: Optional[str] = None


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(default="", max_length=20_000)
    url: Optional[str] = Field(default=None, max_length=2_048)
    context: Optional[str] = Field(default=None, max_length=1_000)
    source_channel: Optional[Literal["web", "sms", "qr", "extension", "email"]] = None
    url_signals: List[UrlSignal] = Field(default_factory=list, max_length=5)
    media_signal: Optional[MediaSignal] = None
    media: Optional[MediaPayload] = None


class TextHighlight(BaseModel):
    start: int
    end: int
    excerpt: str
    category: Category
    severity: Severity
    label: str
    explanation: str


class EvidenceItem(BaseModel):
    id: str
    category: Category
    status: EvidenceStatus
    severity: Severity
    title: str
    detail: str
    source: str
    excerpt: Optional[str] = None
    weight: float = 0.0


class UncertaintyInfo(BaseModel):
    level: UncertaintyLevel
    confidence_low: int
    confidence_high: int
    margin: int
    what_we_know: List[str]
    what_is_uncertain: List[str]
    limitations: List[str]


class SignalBreakdown(BaseModel):
    text_scam_score: int = 0
    url_risk_score: int = 0
    media_manipulation_score: int = 0
    misinformation_risk_score: int = 0


class ScamArchetypeScore(BaseModel):
    key: ScamArchetypeKey
    label: str
    score: int
    matched_signals: List[str] = Field(default_factory=list)


class UpiPaymentSignal(BaseModel):
    raw: str
    payee_address: Optional[str] = None
    payee_name: Optional[str] = None
    amount: Optional[str] = None
    note: Optional[str] = None
    flags: List[str] = Field(default_factory=list)


class MediaForensicsResult(BaseModel):
    analyzed: bool = False
    format: Optional[str] = None
    dimensions: Optional[str] = None
    ela_performed: bool = False
    ela_mean: Optional[float] = None
    ela_std: Optional[float] = None
    ela_max: Optional[int] = None
    high_energy_ratio: Optional[float] = None
    ela_assessment: Optional[str] = None
    ela_preview_data_url: Optional[str] = None
    notes: List[str] = Field(default_factory=list)


class NextStep(BaseModel):
    id: str
    priority: Literal["immediate", "verify", "protect", "report"]
    title: str
    detail: str


class LlmMeta(BaseModel):
    used: bool = False
    provider: Optional[str] = None
    model: Optional[str] = None
    note: str = "Deterministic local engine"


class AnalyzeResponse(BaseModel):
    analysis_id: str
    risk_score: int
    risk_band: RiskBand
    primary_threat: str
    primary_archetype: Optional[ScamArchetypeKey] = None
    scam_archetypes: List[ScamArchetypeScore] = Field(default_factory=list)
    upi_signals: List[UpiPaymentSignal] = Field(default_factory=list)
    summary: str
    plain_language_explanation: str
    signal_breakdown: SignalBreakdown
    uncertainty: UncertaintyInfo
    evidence: List[EvidenceItem]
    highlights: List[TextHighlight]
    url_signals: List[UrlSignal]
    media_signal: Optional[MediaSignal] = None
    media_forensics: MediaForensicsResult
    next_steps: List[NextStep]
    llm: LlmMeta
    recommended_vault_label: str
    analyzed_inputs: Dict[str, bool]
