from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .forensics import analyze_media
from .schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    Category,
    EvidenceItem,
    LlmMeta,
    NextStep,
    RiskBand,
    Severity,
    SignalBreakdown,
    TextHighlight,
    UncertaintyInfo,
    UncertaintyLevel,
    UrlSignal,
)


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: Category
    severity: Severity
    weight: float
    label: str
    explanation: str
    pattern: re.Pattern[str]


TEXT_RULES: List[PatternRule] = [
    PatternRule(
        rule_id="urgency-action",
        category="urgency",
        severity="high",
        weight=22,
        label="Artificial urgency",
        explanation="Time pressure is designed to push you to act before verifying independently.",
        pattern=re.compile(
            r"\b(act now|urgent(?:ly)?|immediately|within \d+\s*(?:min(?:ute)?s?|hrs?|hours?)|"
            r"last warning|final notice|account (?:will be |has been )?(?:suspended|blocked|closed|frozen|deactivated)|"
            r"expires? today|limited time|before midnight|right away)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="credential-harvest",
        category="credential",
        severity="critical",
        weight=34,
        label="Sensitive credential request",
        explanation="Legitimate banks, agencies, and apps never ask for OTPs, PINs, passwords, or recovery phrases via messages.",
        pattern=re.compile(
            r"\b(otp|one[- ]time password|pin\b|cvv|password|passcode|seed phrase|recovery phrase|"
            r"24[- ]word|12[- ]word|private key|share (?:the |your )?code|verify your (?:account|kyc|identity|card))\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="financial-bait",
        category="financial",
        severity="high",
        weight=26,
        label="Financial lure or payment demand",
        explanation="Demands for urgent transfers, gift cards, crypto, or guaranteed returns are strong scam indicators.",
        pattern=re.compile(
            r"\b(gift ?cards?|crypto(?:currency)?|usdt|bitcoin|btc|wire transfer|upi\s*(?:pin|collect|transfer)|"
            r"processing fee|release fee|double your money|guaranteed return|risk[- ]free profit|"
            r"you(?:'ve| have) won|lottery|prize money|unclaimed refund|tax refund|penalty fee)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="impersonation-authority",
        category="impersonation",
        severity="medium",
        weight=18,
        label="Authority or brand impersonation cue",
        explanation="Scammers commonly invoke banks, regulators, courier services, or IT support to manufacture credibility.",
        pattern=re.compile(
            r"\b(kyc (?:team|department|update|expired)|income tax|rbi|irs|customs department|"
            r"police (?:notice|warrant)|digital arrest|federal agent|fedex|dhl|india post|"
            r"bank manager|security team|it helpdesk|customer care|account team)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="secrecy-isolation",
        category="phishing",
        severity="high",
        weight=20,
        label="Secrecy / isolation pressure",
        explanation="Telling you not to consult family, colleagues, or official support removes your safety net.",
        pattern=re.compile(
            r"\b(do not tell|don't tell|keep (?:this )?confidential|do not call|stay on the (?:line|call)|"
            r"don't contact|strictly confidential|secret offer)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="off-platform-redirect",
        category="phishing",
        severity="medium",
        weight=15,
        label="Off-platform contact lure",
        explanation="Moving conversations to WhatsApp, Telegram, or personal emails bypasses platform fraud protections.",
        pattern=re.compile(
            r"\b(dm me on|message (?:us |me )?on (?:whatsapp|telegram)|join (?:our |this )?telegram|"
            r"click (?:the |this )?link below|tap here to claim|open this attachment|install (?:anydesk|teamviewer|rustdesk|apk))\b",
            re.IGNORECASE,
        ),
    ),
]

MISINFO_RULES: List[PatternRule] = [
    PatternRule(
        rule_id="misinfo-absolutism",
        category="misinformation",
        severity="medium",
        weight=18,
        label="Extraordinary / absolute claim",
        explanation="Extreme, unhedged claims ('100% proven', 'miracle cure', 'banned truth') warrant primary-source verification.",
        pattern=re.compile(
            r"\b(100%\s*(?:proven|guaranteed|confirmed|cure|real)|miracle cure|secret they don't want|"
            r"mainstream media won't tell|doctors hate|leaked internal memo|breaking:?.*shocking|"
            r"forward to \d+ people|share before (?:it's |they )?delete)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="misinfo-unverified-stat",
        category="misinformation",
        severity="low",
        weight=10,
        label="Unsourced statistic or authority claim",
        explanation="Claims citing unnamed studies or officials cannot be verified without naming the primary source.",
        pattern=re.compile(
            r"\b(according to (?:a )?(?:leaked|secret|new) study|scientists (?:just )?confirmed|"
            r"sources say|experts claim|government secretly|viral video proves|\d{2,3}%\s+of (?:people|doctors|banks))\b",
            re.IGNORECASE,
        ),
    ),
]

INLINE_URL_PATTERN = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
SUSPICIOUS_TLDS = {"xyz", "top", "zip", "click", "gq", "tk", "ml", "cf", "pw", "icu", "buzz", "support", "rest", "loan"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "shorturl.at", "ow.ly"}
BRAND_KEYWORDS = ("paypal", "google", "microsoft", "apple", "amazon", "chase", "sbi", "hdfc", "icici", "axis", "metamask", "binance", "coinbase", "netflix", "whatsapp")


def _defang(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def _fallback_parse_url(raw: str) -> UrlSignal:
    cleaned = raw.strip()
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    parts = host.split(".") if host else []
    tld = parts[-1] if len(parts) > 1 else ""
    sub_count = max(0, len(parts) - 2)
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
    has_puny = "xn--" in host
    has_user = "@" in (parsed.netloc or "")
    is_short = host in SHORTENERS
    susp_tld = tld in SUSPICIOUS_TLDS
    http_only = parsed.scheme.lower() == "http"
    risky_port = parsed.port not in (None, 80, 443)
    path_terms = [
        t for t in ("login", "signin", "verify", "kyc", "update", "secure", "account", "wallet", "claim", "otp", "password", "auth")
        if t in (parsed.path + "?" + parsed.query).lower()
    ]
    lookalike = None
    for brand in BRAND_KEYWORDS:
        if brand in host and not (host == f"{brand}.com" or host.endswith(f".{brand}.com") or host.endswith(f".{brand}.co.in") or host.endswith(f".{brand}.in")):
            lookalike = brand
            break
    flags: List[str] = []
    if is_ip:
        flags.append("ip_literal_host")
    if has_puny:
        flags.append("punycode_idn_host")
    if has_user:
        flags.append("userinfo_at_trick")
    if is_short:
        flags.append("url_shortener")
    if susp_tld:
        flags.append("suspicious_tld")
    if http_only:
        flags.append("unencrypted_http")
    if lookalike:
        flags.append(f"lookalike_{lookalike}")
    if sub_count >= 3:
        flags.append("excessive_subdomains")
    if path_terms:
        flags.append("credential_path_terms")
    if risky_port:
        flags.append("non_standard_port")
    return UrlSignal(
        original=raw.strip(),
        defanged=_defang(raw.strip()),
        scheme=parsed.scheme.lower(),
        host=host,
        tld=tld,
        subdomain_count=sub_count,
        is_ip_literal=is_ip,
        has_punycode=has_puny,
        has_userinfo=has_user,
        is_shortener=is_short,
        has_suspicious_tld=susp_tld,
        has_risky_port=risky_port,
        is_http_only=http_only,
        lookalike_brand=lookalike,
        suspicious_path_terms=path_terms,
        rdap_status="skipped",
        flags=flags,
    )


def _merge_url_signals(request: AnalyzeRequest) -> List[UrlSignal]:
    merged: Dict[str, UrlSignal] = {}
    for sig in request.url_signals:
        merged[sig.original.strip()] = sig
    if request.url and request.url.strip():
        key = request.url.strip()
        if key not in merged:
            merged[key] = _fallback_parse_url(key)
    for match in INLINE_URL_PATTERN.findall(request.text or ""):
        clean = match.rstrip(".,;:!?")
        if clean not in merged:
            merged[clean] = _fallback_parse_url(clean)
    return list(merged.values())


def _analyze_text(text: str) -> Tuple[int, int, List[EvidenceItem], List[TextHighlight]]:
    if not text.strip():
        return 0, 0, [], []
    scam_score = 0.0
    misinfo_score = 0.0
    evidence: List[EvidenceItem] = []
    highlights: List[TextHighlight] = []

    for rule in TEXT_RULES:
        matches = list(rule.pattern.finditer(text))
        if not matches:
            continue
        scam_score += rule.weight + min(10.0, (len(matches) - 1) * 4.0)
        excerpts = list(dict.fromkeys(m.group(0) for m in matches))[:3]
        evidence.append(
            EvidenceItem(
                id=f"text-{rule.rule_id}",
                category=rule.category,
                status="observed",
                severity=rule.severity,
                title=rule.label,
                detail=f"{rule.explanation} Matched {len(matches)} cue(s).",
                source="Text Pattern Analyzer",
                excerpt=", ".join(excerpts),
                weight=rule.weight,
            )
        )
        for m in matches[:6]:
            highlights.append(
                TextHighlight(
                    start=m.start(),
                    end=m.end(),
                    excerpt=m.group(0),
                    category=rule.category,
                    severity=rule.severity,
                    label=rule.label,
                    explanation=rule.explanation,
                )
            )

    for rule in MISINFO_RULES:
        matches = list(rule.pattern.finditer(text))
        if not matches:
            continue
        misinfo_score += rule.weight + min(8.0, (len(matches) - 1) * 3.0)
        excerpts = list(dict.fromkeys(m.group(0) for m in matches))[:3]
        evidence.append(
            EvidenceItem(
                id=f"claim-{rule.rule_id}",
                category="misinformation",
                status="unverified",
                severity=rule.severity,
                title=rule.label,
                detail=rule.explanation,
                source="Claim Heuristic Inspector",
                excerpt=", ".join(excerpts),
                weight=rule.weight,
            )
        )
        for m in matches[:5]:
            highlights.append(
                TextHighlight(
                    start=m.start(),
                    end=m.end(),
                    excerpt=m.group(0),
                    category="misinformation",
                    severity=rule.severity,
                    label=rule.label,
                    explanation=rule.explanation,
                )
            )

    # Deduplicate overlapping highlight spans (prefer higher severity)
    severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    highlights.sort(key=lambda h: (h.start, -severity_rank.get(h.severity, 0), -(h.end - h.start)))
    non_overlapping: List[TextHighlight] = []
    last_end = -1
    for h in highlights:
        if h.start >= last_end:
            non_overlapping.append(h)
            last_end = h.end

    return min(100, round(scam_score)), min(100, round(misinfo_score)), evidence, non_overlapping


def _analyze_urls(urls: List[UrlSignal]) -> Tuple[int, List[EvidenceItem], List[str]]:
    if not urls:
        return 0, [], []
    max_url_score = 0.0
    evidence: List[EvidenceItem] = []
    uncertain: List[str] = []

    for idx, u in enumerate(urls):
        score = 0.0
        prefix = f"url-{idx}"
        if u.lookalike_brand:
            score += 42
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-lookalike",
                    category="url",
                    status="observed",
                    severity="critical",
                    title=f"Possible brand lookalike domain ({u.lookalike_brand})",
                    detail=f"Host `{u.host}` references '{u.lookalike_brand}' without matching the expected primary domain.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=42,
                )
            )
        if u.has_punycode:
            score += 34
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-punycode",
                    category="url",
                    status="observed",
                    severity="high",
                    title="Internationalized / Punycode host (homograph risk)",
                    detail=f"Host `{u.host}` uses `xn--` encoding, which can visually mimic trusted ASCII letters.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=34,
                )
            )
        if u.has_userinfo:
            score += 35
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-userinfo",
                    category="url",
                    status="observed",
                    severity="high",
                    title="Deceptive `@` authority syntax in URL",
                    detail="URLs containing `@` can disguise the true destination host after the `@` sign.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=35,
                )
            )
        if u.is_ip_literal:
            score += 28
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-ip",
                    category="url",
                    status="observed",
                    severity="high",
                    title="Direct IP address instead of domain name",
                    detail=f"Legitimate services rarely direct users to raw IP endpoints (`{u.host}`).",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=28,
                )
            )
        if u.has_suspicious_tld:
            score += 18
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-tld",
                    category="url",
                    status="observed",
                    severity="medium",
                    title=f"High-abuse top-level domain (.{u.tld})",
                    detail="Low-cost TLDs are frequently used for disposable phishing campaigns.",
                    source="URL Signal Inspector",
                    excerpt=u.host,
                    weight=18,
                )
            )
        if u.suspicious_path_terms:
            score += 18
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-path",
                    category="url",
                    status="observed",
                    severity="medium",
                    title="Account/credential keywords in URL path",
                    detail=f"Path contains sensitive keywords: {', '.join(u.suspicious_path_terms[:5])}.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=18,
                )
            )
        if u.is_shortener:
            score += 16
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-shortener",
                    category="url",
                    status="unverified",
                    severity="medium",
                    title="Shortened link hides final destination",
                    detail=f"`{u.host}` obscures where the link actually leads. Do not open until expanded safely.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=16,
                )
            )
            uncertain.append(f"Final redirect destination of shortened URL ({u.host}) was not fetched for safety.")
        if u.subdomain_count >= 3:
            score += 14
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-subdomains",
                    category="url",
                    status="observed",
                    severity="medium",
                    title="Excessive nested subdomains",
                    detail=f"`{u.host}` has {u.subdomain_count} subdomain levels, a common pattern to push the real domain out of view.",
                    source="URL Signal Inspector",
                    excerpt=u.host,
                    weight=14,
                )
            )
        if u.is_http_only:
            score += 12
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-http",
                    category="url",
                    status="observed",
                    severity="low",
                    title="Unencrypted HTTP link",
                    detail="Connection lacks TLS encryption; never submit credentials or personal data over plain HTTP.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=12,
                )
            )
        if u.domain_age_days is not None:
            if u.domain_age_days < 30:
                score += 28
                evidence.append(
                    EvidenceItem(
                        id=f"{prefix}-domain-age-new",
                        category="source",
                        status="observed",
                        severity="high",
                        title=f"Newly registered domain ({u.domain_age_days} days old)",
                        detail=f"RDAP indicates `{u.host}` was registered recently ({u.domain_created_at or 'unknown date'}). Phishing sites are often freshly created.",
                        source="RDAP Domain Lookup",
                        weight=28,
                    )
                )
            elif u.domain_age_days >= 365:
                evidence.append(
                    EvidenceItem(
                        id=f"{prefix}-domain-age-old",
                        category="source",
                        status="benign",
                        severity="info",
                        title=f"Established domain age ({u.domain_age_days} days)",
                        detail=f"RDAP registration predates {u.domain_created_at or 'one year ago'}. Older domains can still be compromised, so combine with other signals.",
                        source="RDAP Domain Lookup",
                        weight=0,
                    )
                )
        elif u.rdap_status != "found":
            uncertain.append(f"Live domain registration age for `{u.host}` could not be confirmed ({u.rdap_status}).")

        if score == 0 and u.host:
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-syntax-clean",
                    category="url",
                    status="benign",
                    severity="info",
                    title="No obvious URL syntax red flags",
                    detail=f"`{u.host}` did not trigger homograph, IP-literal, or suspicious-TLD rules. This does not guarantee page safety.",
                    source="URL Signal Inspector",
                    weight=0,
                )
            )
        max_url_score = max(max_url_score, min(100.0, score))

    return round(max_url_score), evidence, uncertain


def _risk_band(score: int) -> RiskBand:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "elevated"
    if score >= 20:
        return "guarded"
    return "low"


def _build_next_steps(
    band: RiskBand,
    breakdown: SignalBreakdown,
    has_urls: bool,
    has_media: bool,
) -> List[NextStep]:
    steps: List[NextStep] = []
    if band in ("critical", "elevated"):
        steps.append(
            NextStep(
                id="pause",
                priority="immediate",
                title="Pause — do not click, reply, or pay",
                detail="Close the message or tab before taking any action. Urgent threats are designed to bypass calm judgment.",
            )
        )
    if breakdown.text_scam_score >= 25:
        steps.append(
            NextStep(
                id="verify-channel",
                priority="verify",
                title="Verify through an official independent channel",
                detail="Open your bank/service app directly or dial the official number printed on your card — never the contact details inside the message.",
            )
        )
    if has_urls:
        steps.append(
            NextStep(
                id="no-login-link",
                priority="verify",
                title="Never enter credentials via the pasted link",
                detail="Check the registered root domain carefully (immediately before `.com`/`.in`/etc.) and avoid shortened or newly registered domains.",
            )
        )
    if has_media:
        steps.append(
            NextStep(
                id="reverse-image",
                priority="verify",
                title="Run a reverse-image search & check original source",
                detail="Compare the image with reputable news outlets or earlier uploads to verify context, date, and whether it was cropped or edited.",
            )
        )
    if breakdown.misinformation_risk_score >= 15:
        steps.append(
            NextStep(
                id="cross-check-claim",
                priority="verify",
                title="Cross-check against two primary sources",
                detail="Look for official advisories, peer-reviewed publications, or independent newsrooms before sharing or acting on the claim.",
            )
        )
    steps.append(
        NextStep(
            id="preserve-vault",
            priority="protect",
            title="Seal this evidence report in your PQC Vault",
            detail="Encrypt and ML-DSA-65 sign this Trust Briefing client-side inside the AEGIS VAULT tab so you have a tamper-evident record.",
        )
    )
    if band in ("critical", "elevated"):
        steps.append(
            NextStep(
                id="report",
                priority="report",
                title="Block, report, and alert anyone targeted",
                detail="Report the sender/URL to the platform or national cybercrime helpline (e.g. 1930 / cybercrime.gov.in in India) if money or credentials were exposed.",
            )
        )
    return steps


def analyze_content(request: AnalyzeRequest, max_image_bytes: int) -> AnalyzeResponse:
    has_text = bool(request.text and request.text.strip())
    urls = _merge_url_signals(request)
    has_url = len(urls) > 0
    has_media = bool(request.media_signal or (request.media and request.media.base64_data))

    text_score, misinfo_score, text_evidence, highlights = _analyze_text(request.text or "")
    url_score, url_evidence, url_uncertain = _analyze_urls(urls)
    media_score, media_evidence, media_forensics, merged_media, media_uncertain = analyze_media(
        request.media_signal, request.media, max_image_bytes
    )

    breakdown = SignalBreakdown(
        text_scam_score=text_score,
        url_risk_score=url_score,
        media_manipulation_score=media_score,
        misinformation_risk_score=misinfo_score,
    )

    # Combine peak threat signal with corroborating secondary signals
    scores = sorted(
        [text_score, url_score, media_score, misinfo_score],
        reverse=True,
    )
    combined = scores[0] + 0.25 * scores[1] + 0.1 * scores[2]
    # Multiple modalities lighting up together increases confidence of risk
    active_high = sum(1 for s in scores if s >= 25)
    if active_high >= 2:
        combined += 8.0
    risk_score = int(max(0, min(100, round(combined))))
    band = _risk_band(risk_score)

    all_evidence = text_evidence + url_evidence + media_evidence
    # Sort high-severity observed evidence first
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    status_order = {"observed": 3, "unverified": 2, "benign": 1}
    all_evidence.sort(
        key=lambda e: (status_order.get(e.status, 0), sev_order.get(e.severity, 0), e.weight),
        reverse=True,
    )

    observed_count = sum(1 for e in all_evidence if e.status == "observed")
    unverified_count = sum(1 for e in all_evidence if e.status == "unverified")

    # Calibrated uncertainty band (wider when inputs are sparse, unverified claims dominate, or live checks were skipped)
    margin = 10
    if sum([has_text, has_url, has_media]) == 1:
        margin += 4
    if unverified_count > 0:
        margin += min(12, unverified_count * 4)
    if url_uncertain:
        margin += 4
    if media_uncertain:
        margin += 4
    if not all_evidence:
        margin = 24
    if misinfo_score >= 15 and text_score < 20 and url_score < 20:
        margin += 6
    margin = min(28, max(8, margin))

    ci_low = max(0, risk_score - margin)
    ci_high = min(100, risk_score + margin)
    uncertainty_level: UncertaintyLevel = (
        "high" if margin >= 20 else "moderate" if margin >= 13 else "low"
    )

    what_we_know: List[str] = []
    what_is_uncertain: List[str] = []
    if observed_count > 0:
        what_we_know.append(f"{observed_count} concrete risk signal(s) were directly observed in the submitted content.")
    else:
        what_we_know.append("No high-confidence deception patterns matched the deterministic detectors.")
    if has_url and any(u.rdap_status == "found" for u in urls):
        what_we_know.append("Domain registration metadata was checked via RDAP.")
    if media_forensics.ela_performed:
        what_we_know.append("Image Error Level Analysis (ELA) and metadata inspection completed locally.")

    if unverified_count > 0:
        what_is_uncertain.append(f"{unverified_count} signal(s) are ambiguous or unverified — they warrant checking, not an automatic verdict.")
    what_is_uncertain.extend(url_uncertain)
    what_is_uncertain.extend(media_uncertain)
    if misinfo_score > 0:
        what_is_uncertain.append("Live primary-source fact-check verification was not performed; factual claims remain unverified.")
    if not what_is_uncertain:
        what_is_uncertain.append("Local heuristics cannot inspect live remote page content or unseen sender history.")

    limitations = [
        "AEGIS never blindly fetches untrusted URLs from the server, so post-click webpage contents are not scanned.",
        "Heuristic and ELA signals highlight risk indicators — they are calibrated decision support, not legal proof.",
    ]

    # Pick primary threat label
    dominant = max(
        [
            ("Phishing / Credential Scam", max(text_score, url_score) if url_score >= 30 or text_score >= 30 else 0),
            ("Urgency / Impersonation Scam", text_score),
            ("Suspicious URL / Lookalike Domain", url_score),
            ("Potential Media Manipulation", media_score),
            ("Unverified / Misinformation Claim", misinfo_score),
        ],
        key=lambda item: item[1],
    )
    primary_threat = dominant[0] if dominant[1] >= 18 else "Low-Signal / Ambiguous Content"

    if band == "critical":
        summary = f"High-risk deception indicators detected ({risk_score}/100, range {ci_low}–{ci_high}). Do not act on this before independent verification."
    elif band == "elevated":
        summary = f"Elevated risk signals found ({risk_score}/100, range {ci_low}–{ci_high}). Several red flags match known scam or manipulation tactics."
    elif band == "guarded":
        summary = f"Guarded / mixed signals ({risk_score}/100, range {ci_low}–{ci_high}). Some items need manual verification before trusting."
    else:
        summary = f"No strong deception markers matched ({risk_score}/100, range {ci_low}–{ci_high}). Absence of flags is not proof of safety — verify high-stakes requests."

    plain_explanation = (
        f"Primary assessment: {primary_threat}. "
        f"Observed {observed_count} concrete flag(s) and {unverified_count} uncertain/unverified cue(s). "
        f"Because uncertainty is {uncertainty_level} (±{margin} points), treat the score as a calibrated range rather than a binary Safe/Unsafe stamp."
    )

    label_seed = primary_threat if primary_threat != "Low-Signal / Ambiguous Content" else "Trust Scan Report"
    return AnalyzeResponse(
        analysis_id=str(uuid.uuid4()),
        risk_score=risk_score,
        risk_band=band,
        primary_threat=primary_threat,
        summary=summary,
        plain_language_explanation=plain_explanation,
        signal_breakdown=breakdown,
        uncertainty=UncertaintyInfo(
            level=uncertainty_level,
            confidence_low=ci_low,
            confidence_high=ci_high,
            margin=margin,
            what_we_know=what_we_know,
            what_is_uncertain=what_is_uncertain,
            limitations=limitations,
        ),
        evidence=all_evidence,
        highlights=highlights,
        url_signals=urls,
        media_signal=merged_media,
        media_forensics=media_forensics,
        next_steps=_build_next_steps(band, breakdown, has_url, has_media),
        llm=LlmMeta(),
        recommended_vault_label=f"{label_seed} ({risk_score}/100)",
        analyzed_inputs={"text": has_text, "url": has_url, "media": has_media},
    )
