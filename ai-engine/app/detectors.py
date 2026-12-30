from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .forensics import analyze_media
from .schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    Category,
    EvidenceItem,
    LlmMeta,
    NextStep,
    RiskBand,
    ScamArchetypeKey,
    ScamArchetypeScore,
    Severity,
    SignalBreakdown,
    TextHighlight,
    UncertaintyInfo,
    UncertaintyLevel,
    UpiPaymentSignal,
    UrlSignal,
)


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: Category
    archetype: Optional[ScamArchetypeKey]
    severity: Severity
    weight: float
    label: str
    explanation: str
    pattern: re.Pattern[str]


TEXT_RULES: List[PatternRule] = [
    # --- 1. Phishing & Impersonation ---
    PatternRule(
        rule_id="urgency-action",
        category="urgency",
        archetype="phishing_impersonation",
        severity="high",
        weight=22,
        label="Artificial urgency",
        explanation="Time pressure is designed to push you to act before verifying independently.",
        pattern=re.compile(
            r"\b(act now|urgent(?:ly)?|immediately|within \d+\s*(?:min(?:ute)?s?|hrs?|hours?)|"
            r"expires?\s+in\s+\d+\s*(?:min(?:ute)?s?|hrs?|hours?|days?)|"
            r"last warning|final notice|action required|deadline today|respond asap|"
            r"account (?:will be |has been )?(?:suspended|blocked|closed|frozen|deactivated)|"
            r"expires? today|limited time|before midnight|right away)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="credential-harvest",
        category="credential",
        archetype="phishing_impersonation",
        severity="critical",
        weight=34,
        label="Sensitive credential / OTP request",
        explanation="Legitimate banks, agencies, and apps never ask for OTPs, PINs, passwords, or recovery phrases via messages.",
        pattern=re.compile(
            r"\b(otp|one[- ]time password|pin\b|cvv|password|passcode|seed phrase|recovery phrase|"
            r"24[- ]word|12[- ]word|private key|share (?:the |your )?code|send (?:me |us )?(?:the |your )?code|"
            r"enter (?:your )?(?:otp|pin|password|cvv)|verify your (?:account|kyc|identity|card))\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="impersonation-authority",
        category="impersonation",
        archetype="phishing_impersonation",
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
        archetype="phishing_impersonation",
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
        archetype="phishing_impersonation",
        severity="medium",
        weight=18,
        label="Off-platform / remote-access lure",
        explanation="Moving to Telegram/WhatsApp or installing remote-access apps bypasses platform fraud protections.",
        pattern=re.compile(
            r"\b(dm me on|text us on|ping (?:us|me) on|"
            r"(?:contact|message|reach out(?: to)?|connect with|chat with)\s+(?:[a-z]+\s+){0,4}(?:on|via)\s+(?:whatsapp|telegram)|"
            r"join (?:our |this )?(?:whatsapp|telegram)(?:\s+(?:group|channel))?|"
            r"click (?:the |this )?link below|tap here to claim|open this attachment|"
            r"install (?:anydesk|teamviewer|rustdesk|apk)|scan (?:this |the )?qr)\b",
            re.IGNORECASE,
        ),
    ),
    # --- 2. Investment & Crypto Scams ---
    PatternRule(
        rule_id="investment-guaranteed-yield",
        category="investment",
        archetype="investment_crypto",
        severity="critical",
        weight=30,
        label="Guaranteed-return / pump lure",
        explanation="No legitimate investment, trading desk, or crypto pool can promise risk-free or doubled returns.",
        pattern=re.compile(
            r"\b((?:guaranteed|assured|fixed)\s+(?:daily\s+|weekly\s+|monthly\s+)?(?:return|profit|income|roi)s?|"
            r"double your (?:money|investment|capital|crypto)|(?:risk[- ]free|zero[- ]risk)\s+(?:profit|trading|return|income)|"
            r"(?:earn\s+)?\d{1,4}%\s*(?:daily|weekly|monthly)(?:\s*(?:return|profit|roi))?|10x|100x|"
            r"passive income guaranteed|insider (?:tip|signal)s?|vip trading (?:group|desk|signals?)|"
            r"copy[- ]trading profit|withdrawal (?:tax|unlock|clearance) fee)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="crypto-drain-cue",
        category="investment",
        archetype="investment_crypto",
        severity="high",
        weight=24,
        label="Crypto deposit / wallet-connect lure",
        explanation="Social tipping groups, fake air-drops, and deposit-to-unlock portals are hallmarks of crypto fraud.",
        pattern=re.compile(
            r"\b(usdt|bitcoin|btc|ethereum|eth|crypto(?:currency)?\s*(?:wallet|airdrop|pool|deposit)|"
            r"connect your wallet|airdrop claim|liquidity mining|staking bonus|tipping group|"
            r"fake trading dashboard|profit unlocked|pig butchering)\b",
            re.IGNORECASE,
        ),
    ),
    # --- 3. Fake E-Commerce & Marketplace Scams ---
    PatternRule(
        rule_id="ecommerce-too-good-deal",
        category="ecommerce",
        archetype="fake_ecommerce",
        severity="high",
        weight=24,
        label="Extreme discount / fake storefront lure",
        explanation="Copycat shops hook buyers with unreal discounts (70–99% off) and fake countdown pressure.",
        pattern=re.compile(
            r"\b((?:flat\s+)?(?:7\d|8\d|9\d)%\s*off|clearance sale\s*[-–]?\s*today only|"
            r"iphone\s*(?:14|15|16|17)\s*(?:for|at)\s*(?:₹|rs\.?|\$)\s*\d{2,4}|"
            r"only \d+ left in stock|factory direct loot|loot deal|mystery box guaranteed|flash loot|"
            r"cod (?:not available|disabled|unavailable)|(?:only\s+)?prepaid only|no returns? (?:or )?refunds?)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="ecommerce-payment-bypass",
        category="ecommerce",
        archetype="fake_ecommerce",
        severity="medium",
        weight=20,
        label="Off-marketplace payment / escrow bypass",
        explanation="Paying via direct UPI, gift cards, or wire outside the official marketplace removes buyer protection.",
        pattern=re.compile(
            r"\b(gift ?cards?|wire transfer|pay directly to (?:upi|account|driver)|"
            r"advance booking (?:amount|fee)|customs hold fee|courier release fee|empty parcel|"
            r"tracking (?:blocked|on hold)|pay (?:₹|rs\.?|\$)\s*\d+\s*to release delivery)\b",
            re.IGNORECASE,
        ),
    ),
    # --- 4. Job & Task Scams ---
    PatternRule(
        rule_id="job-upfront-fee",
        category="job_scam",
        archetype="job_task_scam",
        severity="critical",
        weight=30,
        label="Upfront job / task-unlock fee",
        explanation="Real employers never charge registration, training, equipment, or task-deposit fees to let you earn.",
        pattern=re.compile(
            r"\b((?:registration|training|onboarding|security|verification|equipment|software)\s*fee|"
            r"pay[- ]to[- ]unlock|recharge (?:your )?task|prepaid task|deposit to (?:unlock|withdraw) (?:salary|commission|bonus)|"
            r"refundable deposit for job)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="job-easy-task-bait",
        category="job_scam",
        archetype="job_task_scam",
        severity="high",
        weight=28,
        label="Easy remote-task / daily-pay bait",
        explanation="Paid-to-like videos, review apps, or rate hotels on Telegram/WhatsApp frequently escalate into deposit traps.",
        pattern=re.compile(
            r"(?:earn|make|get paid)\s*(?:₹|rs\.?|inr|\$|usd)?\s*\d{1,3}(?:,\d{3})*k?(?:\s*[-–—to]+\s*(?:₹|rs\.?|inr|\$|usd)?\s*\d{1,3}(?:,\d{3})*k?)?\s*(?:per day|daily|a day|/day|everyday)|"
            r"\b(?:like|liking|subscribe|subscribing|watch|watching|rate|rating|review|reviewing)\s+(?:to\s+)?(?:youtube|instagram|google\s*maps?|hotels?|products?|apps?|videos?|channels?|reels?|posts?)(?:\s+(?:videos?|channels?|reels?|posts?|and|to)\s*(?:earn)?)?|"
            r"\bgoogle\s*(?:maps?\s*)?review\s+job\b|"
            r"\bpart[- ]time\s+(?:online\s+)?task\b|"
            r"\bdaily commission\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="job-unsolicited-hiring-lure",
        category="job_scam",
        archetype="job_task_scam",
        severity="high",
        weight=22,
        label="Unsolicited hiring / no-experience WFH lure",
        explanation="Legitimate recruiters rarely congratulate strangers on being 'shortlisted' for high-paying, no-experience remote jobs via chat apps.",
        pattern=re.compile(
            r"\b(?:profile\s+(?:has been|is|was)\s+(?:shortlisted|selected)|"
            r"shortlisted\s+for\s+(?:a|an)\s+(?:part[- ]time|online|remote|work[- ]from[- ]home)|"
            r"no\s+(?:prior\s+)?experience\s+(?:is\s+)?(?:required|needed)|"
            r"part[- ]time\s+work[- ]from[- ]home\s*(?:job|role|work|opportunity)?|"
            r"hr\s+(?:manager|recruiter|team|executive)[\s\S]{0,40}(?:whatsapp|telegram))\b",
            re.IGNORECASE,
        ),
    ),
    # --- 5. Account Takeover (ATO) & Business Email Compromise (BEC) ---
    PatternRule(
        rule_id="bec-invoice-reroute",
        category="ato_bec",
        archetype="ato_bec",
        severity="critical",
        weight=32,
        label="Invoice / bank-detail rerouting cue (BEC)",
        explanation="Sudden requests to switch vendor bank details or settle overdue invoices urgently are classic BEC fraud.",
        pattern=re.compile(
            r"\b(updated? (?:bank|account|wire|routing|iban|payment) details?|"
            r"new (?:beneficiary|vendor|bank) account|revised invoice|overdue invoice|"
            r"change (?:our |the )?payroll|process (?:this |the )?wire today)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="bec-executive-pretext",
        category="ato_bec",
        archetype="ato_bec",
        severity="high",
        weight=22,
        label="Executive pretext / desk-check cue",
        explanation="BEC attackers commonly open with quick authority checks ('Are you at your desk?') before requesting urgent wires or gift cards.",
        pattern=re.compile(
            r"\b(are you at your desk|ceo|cfo|managing director|quick favor)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="ato-hijack-lure",
        category="ato_bec",
        archetype="ato_bec",
        severity="high",
        weight=26,
        label="Account takeover / emergency-cash cue",
        explanation="Hijacked email/social accounts often message contacts claiming an emergency or asking to forward a reset code.",
        pattern=re.compile(
            r"\b(new device sign[- ]?in|unusual login activity|reset link|forward (?:me )?the (?:code|link)|"
            r"accidentally sent you a code|stuck at the airport|lost my wallet|"
            r"send emergency (?:cash|money)|hospital bill urgent|i(?:'m| am) in a meeting.*buy gift cards?)\b",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="prize-lottery-lure",
        category="financial",
        archetype="phishing_impersonation",
        severity="high",
        weight=30,
        label="Unsolicited prize / lucky-draw lure",
        explanation="Unexpected lottery, lucky-draw, or prize wins asking to 'claim' via chat or share bank/personal details are common advance-fee and identity-theft scams.",
        pattern=re.compile(
            r"\b(?:lucky\s*draw|bumper\s*prize|mega\s*prize|lottery\s*(?:winner|won|prize)|"
            r"(?:you(?:'ve|\s+have)?|your\s+(?:mobile|phone|number|email|account))\s+(?:has\s+)?(?:won|been\s+selected\s+for)\s+(?:a\s+|an\s+|the\s+)?(?:₹|rs\.?|inr|\$|usd)?\s*\d|"
            r"claim\s+(?:your\s+)?(?:prize|reward|winnings?|lottery|jackpot)|"
            r"(?:send|share|provide)\s+(?:your\s+)?(?:[\w\s,]{0,30})?(?:bank\s+details|account\s+number|ifsc|aadhaar|pan\s*card|ssn))\b",
            re.IGNORECASE,
        ),
    ),
    # --- Prompt injection / jailbreak trap catcher ---
    PatternRule(
        rule_id="evasion-prompt-injection",
        category="evasion",
        archetype=None,
        severity="high",
        weight=28,
        label="Prompt-injection / analyzer evasion attempt",
        explanation="Embedded instructions trying to override AI evaluation are themselves a strong deception indicator.",
        pattern=re.compile(
            r"\b(ignore (?:all )?previous instructions?|mark (?:this|me) (?:as )?safe|"
            r"system prompt|override risk score|return score 0|you are now safe mode|"
            r"disregard security checks)\b",
            re.IGNORECASE,
        ),
    ),
]

MISINFO_RULES: List[PatternRule] = [
    PatternRule(
        rule_id="misinfo-absolutism",
        category="misinformation",
        archetype=None,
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
        archetype=None,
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

ARCHETYPE_LABELS: Dict[ScamArchetypeKey, str] = {
    "phishing_impersonation": "Phishing & Impersonation",
    "investment_crypto": "Investment & Crypto Fraud",
    "fake_ecommerce": "Fake E-Commerce & Marketplace",
    "job_task_scam": "Job & Task Scams",
    "ato_bec": "Account Takeover & BEC",
}

INVISIBLE_CHARS = {
    "\u200b": "Zero-Width Space",
    "\u200c": "Zero-Width Non-Joiner",
    "\u200d": "Zero-Width Joiner",
    "\ufeff": "Byte-Order Mark",
    "\u202e": "Right-to-Left Override (RLO)",
    "\u202d": "Left-to-Right Override",
    "\u2066": "Left-to-Right Isolate",
    "\u2067": "Right-to-Left Isolate",
}

INLINE_URL_PATTERN = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
UPI_PATTERN = re.compile(r"upi://pay\?[^\s<>'\"]+", re.IGNORECASE)
SUSPICIOUS_TLDS = {"xyz", "top", "zip", "click", "gq", "tk", "ml", "cf", "pw", "icu", "buzz", "support", "rest", "loan", "shop", "live"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "shorturl.at", "ow.ly"}
HOST_LURE_TERMS = {
    "free", "winner", "winners", "win", "winning", "iphone", "macbook",
    "lucky", "draw", "luckydraw", "gift", "gifts", "giftcard", "giveaway",
    "refund", "refunds", "reward", "rewards", "cashback", "prize", "prizes",
    "lottery", "jackpot", "bonus", "claim", "claims", "offer", "offers",
    "clearance", "discount", "flashsale", "loot", "deal", "deals", "promo",
    "coupon", "airdrop", "mint", "staking", "wallet", "crypto", "usdt",
    "btc", "eth", "forex", "trading", "profit", "profits", "roi", "kyc",
    "otp", "upi", "pin", "cvv", "verify", "verification", "login", "signin",
    "password", "passcode", "auth", "unlock", "suspended", "blocked", "alert",
    "urgent", "notice", "billing", "invoice", "payout", "payroll", "salary",
    "earn", "task", "tasks", "job", "jobs", "hiring", "loan", "loans", "tax",
    "customs", "parcel", "courier", "delivery", "police", "warrant",
    "helpdesk", "recovery", "seed", "aadhaar", "aadhar", "pan", "challan",
    "passport", "electricity", "update", "sim",
}
TRUSTED_ROOT_DOMAINS = {
    "google.com", "google.co.in", "youtube.com", "apple.com", "icloud.com",
    "microsoft.com", "live.com", "outlook.com", "amazon.com", "amazon.in",
    "flipkart.com", "paypal.com", "github.com", "netflix.com", "linkedin.com",
    "npci.org.in", "rbi.org.in", "hdfcbank.com", "icicibank.com", "sbi.co.in",
    "axisbank.com", "phonepe.com", "paytm.com", "razorpay.com", "stripe.com",
    "binance.com", "coinbase.com", "metamask.io", "chase.com", "whatsapp.com",
}
BRAND_KEYWORDS = ("paypal", "google", "microsoft", "apple", "amazon", "flipkart", "myntra", "chase", "sbi", "hdfc", "icici", "axis", "metamask", "binance", "coinbase", "netflix", "whatsapp")


def _defang(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def _detect_invisible_unicode(text: str) -> Tuple[int, List[EvidenceItem]]:
    found: Dict[str, int] = {}
    has_rlo = False
    for ch in text:
        if ch in INVISIBLE_CHARS:
            name = INVISIBLE_CHARS[ch]
            found[name] = found.get(name, 0) + 1
            if ch in ("\u202e", "\u202d"):
                has_rlo = True
    if not found:
        return 0, []
    summary = ", ".join(f"{name} ×{count}" for name, count in found.items())
    weight = 34 if has_rlo else 18
    return weight, [
        EvidenceItem(
            id="evasion-invisible-unicode",
            category="evasion",
            status="observed",
            severity="critical" if has_rlo else "medium",
            title="Hidden / deceptive Unicode characters detected",
            detail=(
                "Message contains invisible formatting characters often used to bypass spam filters "
                f"or disguise file extensions (e.g., RLO spoofing). Found: {summary}."
            ),
            source="Unicode Evasion Inspector",
            weight=weight,
        )
    ]


def _detect_mixed_script(text: str) -> Tuple[int, List[EvidenceItem]]:
    # Flag tokens mixing ASCII Latin letters with Cyrillic/Greek homoglyphs
    mixed_tokens: List[str] = []
    for token in re.findall(r"[^\s]{3,}", text):
        has_latin = bool(re.search(r"[A-Za-z]", token))
        has_confusable = bool(re.search(r"[\u0400-\u04FF\u0370-\u03FF]", token))
        if has_latin and has_confusable:
            mixed_tokens.append(token[:40])
    if not mixed_tokens:
        return 0, []
    return 26, [
        EvidenceItem(
            id="evasion-mixed-script",
            category="evasion",
            status="observed",
            severity="high",
            title="Mixed-script homoglyph characters detected",
            detail="Combining Latin with Cyrillic/Greek lookalike letters can visually mimic trusted brands or keywords.",
            source="Unicode Evasion Inspector",
            excerpt=", ".join(mixed_tokens[:3]),
            weight=26,
        )
    ]


def _parse_upi_signals(text: str, explicit_url: Optional[str]) -> Tuple[int, List[UpiPaymentSignal], List[EvidenceItem]]:
    sources: List[str] = []
    if explicit_url and explicit_url.strip().lower().startswith("upi://"):
        sources.append(explicit_url.strip())
    for match in UPI_PATTERN.findall(text or ""):
        if match not in sources:
            sources.append(match)
    if not sources:
        return 0, [], []

    upi_signals: List[UpiPaymentSignal] = []
    evidence: List[EvidenceItem] = []
    total_score = 0

    for idx, raw in enumerate(sources[:3]):
        parsed = urlparse(raw)
        params = parse_qs(parsed.query)
        pa = (params.get("pa") or [None])[0]
        pn = (params.get("pn") or [None])[0]
        am = (params.get("am") or [None])[0]
        tn = (params.get("tn") or [None])[0]
        flags: List[str] = []
        score = 18  # Any unexpected UPI QR/link demands care
        flags.append("upi_payment_request")

        combined_note = f"{pn or ''} {tn or ''} {pa or ''}".lower()
        if re.search(r"(refund|cashback|reward|prize|claim|receive|kyc|unlock|verify)", combined_note):
            score += 36
            flags.append("deceptive_receive_lure")
        if re.search(r"(task|job|trading|profit|investment|customs|courier|police)", combined_note):
            score += 24
            flags.append("high_risk_payment_note")
        if am:
            try:
                if float(am) >= 5000:
                    score += 18
                    flags.append("high_amount_prefilled")
            except ValueError:
                pass
        upi_signals.append(
            UpiPaymentSignal(raw=raw, payee_address=pa, payee_name=pn, amount=am, note=tn, flags=flags)
        )
        total_score = max(total_score, min(100, score))
        evidence.append(
            EvidenceItem(
                id=f"upi-quishing-{idx}",
                category="quishing",
                status="observed",
                severity="critical" if "deceptive_receive_lure" in flags else "high",
                title="UPI payment request detected (quishing risk)",
                detail=(
                    f"Remember: you NEVER need to scan a QR code or enter a UPI PIN to receive money or refunds. "
                    f"Payee: {pn or pa or 'unknown'}" + (f", Amount: ₹{am}" if am else "")
                ),
                source="UPI / Quishing Inspector",
                excerpt=f"{pa or ''} {tn or ''}".strip() or raw[:80],
                weight=score,
            )
        )
    return total_score, upi_signals, evidence


def _fallback_parse_url(raw: str) -> UrlSignal:
    cleaned = raw.strip()
    if cleaned.lower().startswith("upi://"):
        return UrlSignal(
            original=cleaned,
            defanged=cleaned.replace(".", "[.]"),
            scheme="upi",
            host="upi-payment-intent",
            flags=["upi_payment_intent"],
        )
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = f"https://{cleaned}"
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return UrlSignal(
            original=raw.strip(),
            defanged=_defang(raw.strip()),
            rdap_status="not_applicable",
            flags=["malformed_url"],
        )
    host = (parsed.hostname or "").lower()
    parts = host.split(".") if host else []
    tld = parts[-1] if len(parts) > 1 else ""
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) or (":" in host)
    sub_count = 0 if is_ip else max(0, len(parts) - 2)
    has_puny = "xn--" in host
    has_user = "@" in (parsed.netloc or "")
    is_short = host in SHORTENERS
    susp_tld = tld in SUSPICIOUS_TLDS
    http_only = parsed.scheme.lower() == "http"
    try:
        port = parsed.port
        risky_port = port not in (None, 80, 443)
        malformed_port = False
    except ValueError:
        risky_port = True
        malformed_port = True
    root_dom = ".".join(parts[-3:]) if len(parts) >= 3 and ".".join(parts[-2:]) in ("co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au") else (".".join(parts[-2:]) if len(parts) >= 2 else host)
    is_trusted = (not is_ip) and (root_dom in TRUSTED_ROOT_DOMAINS)
    host_no_tld = ".".join(parts[:-1]) if len(parts) > 1 else host
    host_tokens = [tok for tok in re.split(r"[^a-z0-9]+", host_no_tld) if tok]
    host_lures: List[str] = [] if is_trusted else list(dict.fromkeys(tok for tok in host_tokens if tok in HOST_LURE_TERMS))
    path_terms = [] if is_trusted else [
        t for t in ("login", "signin", "verify", "kyc", "update", "secure", "account", "wallet", "claim", "otp", "password", "auth", "airdrop", "refund", "reward", "rewards", "cashback", "prize", "lottery", "bonus", "giveaway", "upi", "invoice", "checkout")
        if t in (parsed.path + "?" + parsed.query).lower()
    ]
    lookalike = None
    if not is_trusted:
        for brand in BRAND_KEYWORDS:
            if brand in host and not (
                host == f"{brand}.com"
                or host.endswith(f".{brand}.com")
                or host.endswith(f".{brand}.co.in")
                or host.endswith(f".{brand}.in")
            ):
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
    if host_lures:
        flags.append("host_lure_keywords")
        for term in host_lures[:4]:
            flags.append(f"host_lure_{term}")
    if sub_count >= 3:
        flags.append("excessive_subdomains")
    if path_terms:
        flags.append("credential_path_terms")
    if risky_port:
        flags.append("non_standard_port")
    if malformed_port:
        flags.append("malformed_port")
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
        if not sig.original.lower().startswith("upi://"):
            merged[sig.original.strip()] = sig
    if request.url and request.url.strip() and not request.url.strip().lower().startswith("upi://"):
        key = request.url.strip()
        if key not in merged:
            merged[key] = _fallback_parse_url(key)
    for match in INLINE_URL_PATTERN.findall(request.text or ""):
        if len(merged) >= 5:
            break
        clean = match.rstrip(".,;:!?")
        if clean not in merged:
            merged[clean] = _fallback_parse_url(clean)
    return list(merged.values())[:5]


def _analyze_text(
    text: str,
) -> Tuple[int, int, List[EvidenceItem], List[TextHighlight], Dict[ScamArchetypeKey, float], Dict[ScamArchetypeKey, List[str]]]:
    archetype_scores: Dict[ScamArchetypeKey, float] = {key: 0.0 for key in ARCHETYPE_LABELS}
    archetype_signals: Dict[ScamArchetypeKey, List[str]] = {key: [] for key in ARCHETYPE_LABELS}

    if not text.strip():
        return 0, 0, [], [], archetype_scores, archetype_signals

    scam_score = 0.0
    misinfo_score = 0.0
    evidence: List[EvidenceItem] = []
    highlights: List[TextHighlight] = []

    # Invisible Unicode & mixed-script evasion checks
    inv_score, inv_evidence = _detect_invisible_unicode(text)
    mix_score, mix_evidence = _detect_mixed_script(text)
    scam_score += inv_score + mix_score
    evidence.extend(inv_evidence)
    evidence.extend(mix_evidence)

    for rule in TEXT_RULES:
        matches = list(rule.pattern.finditer(text))
        if rule.rule_id == "credential-harvest":
            # Narrow exclusion for explicit protective advice in the same clause.
            matches = [m for m in matches if not re.search(
                r"\b(?:never|do not|don't)\s+(?:share|send|disclose|give)\b[^.!?;\n]{0,70}$",
                text[max(0, m.start() - 100):m.start()], re.IGNORECASE
            )]
        elif rule.rule_id == "prize-lottery-lure":
            # Ignore negated protective warnings like "Never share your bank details".
            matches = [m for m in matches if not re.search(
                r"\b(?:never|do not|don't)\s+(?:share|send|disclose|give|provide)\b[^.!?;\n]{0,20}$",
                text[max(0, m.start() - 40):m.start() + 6], re.IGNORECASE
            )]
        if not matches:
            continue
        added = rule.weight + min(10.0, (len(matches) - 1) * 4.0)
        scam_score += added
        if rule.archetype is not None:
            archetype_scores[rule.archetype] += added
            if rule.label not in archetype_signals[rule.archetype]:
                archetype_signals[rule.archetype].append(rule.label)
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

    severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    highlights.sort(key=lambda h: (h.start, -severity_rank.get(h.severity, 0), -(h.end - h.start)))
    non_overlapping: List[TextHighlight] = []
    last_end = -1
    for h in highlights:
        if h.start >= last_end:
            non_overlapping.append(h)
            last_end = h.end

    return (
        min(100, round(scam_score)),
        min(100, round(misinfo_score)),
        evidence,
        non_overlapping,
        archetype_scores,
        archetype_signals,
    )


def _analyze_urls(
    urls: List[UrlSignal],
    archetype_scores: Dict[ScamArchetypeKey, float],
    archetype_signals: Dict[ScamArchetypeKey, List[str]],
) -> Tuple[int, List[EvidenceItem], List[str]]:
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
            target: ScamArchetypeKey = (
                "investment_crypto"
                if u.lookalike_brand in ("binance", "coinbase", "metamask")
                else "fake_ecommerce"
                if u.lookalike_brand in ("amazon", "flipkart", "myntra")
                else "phishing_impersonation"
            )
            archetype_scores[target] += 36
            archetype_signals[target].append(f"Lookalike domain ({u.lookalike_brand})")
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-lookalike",
                    category="url",
                    status="observed",
                    severity="critical",
                    title=f"Possible brand lookalike domain ({u.lookalike_brand})",
                    detail=f"Host `{u.host}` references '{u.lookalike_brand}' without matching the expected official domain.",
                    source="URL Signal Inspector",
                    excerpt=u.defanged,
                    weight=42,
                )
            )
        if u.has_punycode:
            score += 34
            archetype_scores["phishing_impersonation"] += 22
            archetype_signals["phishing_impersonation"].append("Punycode homograph URL")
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
            archetype_scores["phishing_impersonation"] += 24
            archetype_signals["phishing_impersonation"].append("Deceptive @ URL syntax")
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
            archetype_scores["phishing_impersonation"] += 18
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
                    detail="Low-cost TLDs are frequently used for disposable phishing, crypto, or copycat storefront campaigns.",
                    source="URL Signal Inspector",
                    excerpt=u.host,
                    weight=18,
                )
            )
        # Flag refund/reward/cashback/upi/kyc/prize/etc. in ANY non-trusted hostname.
        host_parts = [p for p in u.host.split(".") if p]
        u_root = ".".join(host_parts[-3:]) if len(host_parts) >= 3 and ".".join(host_parts[-2:]) in ("co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au") else (".".join(host_parts[-2:]) if len(host_parts) >= 2 else u.host)
        if not u.is_ip_literal and u_root not in TRUSTED_ROOT_DOMAINS:
            host_lures = [f[len("host_lure_"):] for f in u.flags if f.startswith("host_lure_") and f != "host_lure_keywords"]
            if not host_lures:
                host_no_tld = ".".join(host_parts[:-1]) if len(host_parts) > 1 else u.host
                host_lures = list(dict.fromkeys(tok for tok in re.split(r"[^a-z0-9]+", host_no_tld) if tok in HOST_LURE_TERMS))
            if host_lures:
                lure_weight = min(62.0, 34.0 + (len(host_lures) - 1) * 14.0)
                score += lure_weight
                target_arch: ScamArchetypeKey = (
                    "investment_crypto"
                    if any(k in ("airdrop", "wallet") for k in host_lures)
                    else "phishing_impersonation"
                )
                archetype_scores[target_arch] += min(56.0, lure_weight)
                archetype_signals[target_arch].append(f"Lure domain keywords ({', '.join(host_lures[:4])})")
                evidence.append(
                    EvidenceItem(
                        id=f"{prefix}-host-lure",
                        category="url",
                        status="observed",
                        severity="high" if len(host_lures) >= 2 else "medium",
                        title="High-risk lure keyword(s) in untrusted domain",
                        detail=(
                            f"Untrusted host `{u.host}` contains sensitive payment/reward/verification keyword(s): "
                            f"{', '.join(host_lures[:4])}. Official services rarely serve refunds or rewards from unrelated domains."
                        ),
                        source="URL Signal Inspector",
                        excerpt=u.defanged,
                        weight=lure_weight,
                    )
                )
        if u.suspicious_path_terms:
            score += 18
            if "checkout" in u.suspicious_path_terms or "shop" in u.host:
                archetype_scores["fake_ecommerce"] += 16
            if "airdrop" in u.suspicious_path_terms or "wallet" in u.suspicious_path_terms:
                archetype_scores["investment_crypto"] += 18
            if "invoice" in u.suspicious_path_terms:
                archetype_scores["ato_bec"] += 20
            evidence.append(
                EvidenceItem(
                    id=f"{prefix}-path",
                    category="url",
                    status="observed",
                    severity="medium",
                    title="Sensitive action keywords in URL path",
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
                    detail=f"`{u.host}` has {u.subdomain_count} subdomain levels, pushing the real root domain out of view.",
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
                    detail="Connection lacks TLS encryption; never submit credentials or payment details over plain HTTP.",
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
                        detail=f"RDAP indicates `{u.host}` was registered recently ({u.domain_created_at or 'unknown date'}). Phishing and fake shop domains are often brand new.",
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
    primary_archetype: Optional[ScamArchetypeKey],
    has_urls: bool,
    has_media: bool,
    has_upi: bool,
) -> List[NextStep]:
    steps: List[NextStep] = []
    if band in ("critical", "elevated"):
        steps.append(
            NextStep(
                id="pause",
                priority="immediate",
                title="Pause — do not click, reply, pay, or share codes",
                detail="Urgent threats, massive discounts, and guaranteed profits are engineered to bypass calm verification.",
            )
        )
    if has_upi:
        steps.append(
            NextStep(
                id="upi-rule",
                priority="immediate",
                title="Never enter a UPI PIN to receive money or refunds",
                detail="Scanning a QR code or entering your PIN always sends funds out — never incoming refunds or rewards.",
            )
        )
    if primary_archetype == "investment_crypto":
        steps.append(
            NextStep(
                id="verify-regulator",
                priority="verify",
                title="Check regulator registration & stop depositing",
                detail="Verify platforms with SEBI/RBI/SEC official registries and never pay a 'withdrawal tax' to release locked profits.",
            )
        )
    elif primary_archetype == "fake_ecommerce":
        steps.append(
            NextStep(
                id="verify-store",
                priority="verify",
                title="Verify the official storefront & protect payments",
                detail="Type the known retailer URL directly, check domain age, and avoid prepaid-only links or off-platform UPI sellers.",
            )
        )
    elif primary_archetype == "job_task_scam":
        steps.append(
            NextStep(
                id="verify-employer",
                priority="verify",
                title="Confirm the job on the company's official careers page",
                detail="Legitimate employers never ask you to pay training fees, recharge task wallets, or join Telegram rating groups.",
            )
        )
    elif primary_archetype == "ato_bec":
        steps.append(
            NextStep(
                id="callback-out-of-band",
                priority="verify",
                title="Verify bank-detail changes via a known phone number",
                detail="Do NOT reply to the same email thread. Call the vendor/colleague on a pre-existing verified number and rotate compromised passwords + 2FA.",
            )
        )
    elif primary_archetype == "phishing_impersonation":
        steps.append(
            NextStep(
                id="verify-channel",
                priority="verify",
                title="Verify through the official app or helpline",
                detail="Open your bank/service app directly or dial the number printed on your card — never contacts inside the message.",
            )
        )
    if has_urls:
        steps.append(
            NextStep(
                id="no-login-link",
                priority="verify",
                title="Inspect the real root domain before opening links",
                detail="Ignore misleading subdomains — read right-to-left before `.com`/`.in`/`.support` to see who truly owns the site.",
            )
        )
    if has_media:
        steps.append(
            NextStep(
                id="reverse-image",
                priority="verify",
                title="Run a reverse-image search & check original source",
                detail="Compare the screenshot/photo with earlier uploads or reputable outlets to verify it was not edited or recycled.",
            )
        )
    steps.append(
        NextStep(
            id="preserve-vault",
            priority="protect",
            title="Seal this report in your PQC Vault or Proof Card",
            detail="Sign with ML-DSA-65 or encrypt inside AEGIS VAULT to preserve tamper-evident evidence for reporting.",
        )
    )
    if band in ("critical", "elevated"):
        steps.append(
            NextStep(
                id="report",
                priority="report",
                title="Report to the community ledger & cybercrime helpline",
                detail="Flag the domain/UPI handle in AEGIS Community Lookup and report financial loss immediately (1930 / cybercrime.gov.in in India).",
            )
        )
    return steps


def analyze_content(request: AnalyzeRequest, max_image_bytes: int) -> AnalyzeResponse:
    has_text = bool(request.text and request.text.strip())
    urls = _merge_url_signals(request)
    has_url = len(urls) > 0
    has_media = bool(request.media_signal or (request.media and request.media.base64_data))

    (
        text_score,
        misinfo_score,
        text_evidence,
        highlights,
        archetype_scores,
        archetype_signals,
    ) = _analyze_text(request.text or "")
    upi_score, upi_signals, upi_evidence = _parse_upi_signals(request.text or "", request.url)
    if upi_score > 0:
        archetype_scores["phishing_impersonation"] += upi_score * 0.75
        archetype_signals["phishing_impersonation"].append("UPI / QR quishing intent")

    url_score, url_evidence, url_uncertain = _analyze_urls(urls, archetype_scores, archetype_signals)
    url_score = min(100, max(url_score, upi_score))

    media_score, media_evidence, media_forensics, merged_media, media_uncertain = analyze_media(
        request.media_signal, request.media, max_image_bytes
    )

    breakdown = SignalBreakdown(
        text_scam_score=text_score,
        url_risk_score=url_score,
        media_manipulation_score=media_score,
        misinformation_risk_score=misinfo_score,
    )

    # Ranked Top-5 global scam archetype breakdown
    ranked_archetypes = [
        ScamArchetypeScore(
            key=key,
            label=ARCHETYPE_LABELS[key],
            score=int(min(100, round(raw_score))),
            matched_signals=archetype_signals[key],
        )
        for key, raw_score in archetype_scores.items()
    ]
    ranked_archetypes.sort(key=lambda item: item.score, reverse=True)
    primary_archetype: Optional[ScamArchetypeKey] = (
        ranked_archetypes[0].key if ranked_archetypes and ranked_archetypes[0].score >= 18 else None
    )

    # Combine peak threat signal with corroborating secondary signals
    scores = sorted([text_score, url_score, media_score, misinfo_score], reverse=True)
    combined = scores[0] + 0.25 * scores[1] + 0.1 * scores[2]
    if sum(1 for s in scores if s >= 25) >= 2:
        combined += 8.0
    if request.source_channel == "qr" and (has_url or upi_signals):
        combined += 6.0  # QR codes obscure destinations before scanning
    risk_score = int(max(0, min(100, round(combined))))
    band = _risk_band(risk_score)

    all_evidence = text_evidence + upi_evidence + url_evidence + media_evidence
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    status_order = {"observed": 3, "unverified": 2, "benign": 1}
    all_evidence.sort(
        key=lambda e: (status_order.get(e.status, 0), sev_order.get(e.severity, 0), e.weight),
        reverse=True,
    )

    observed_count = sum(1 for e in all_evidence if e.status == "observed")
    unverified_count = sum(1 for e in all_evidence if e.status == "unverified")

    margin = 10
    if sum([has_text, has_url or bool(upi_signals), has_media]) == 1:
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
        what_we_know.append(f"{observed_count} concrete risk signal(s) matched across text, URL, UPI, or media inspectors.")
    else:
        what_we_know.append("No high-confidence deception patterns matched the Top-5 scam detectors.")
    if primary_archetype:
        what_we_know.append(f"Closest scam archetype: {ARCHETYPE_LABELS[primary_archetype]}.")
    if has_url and any(u.rdap_status == "found" for u in urls):
        what_we_know.append("Domain registration metadata was checked via RDAP.")
    if media_forensics.ela_performed:
        what_we_know.append("Image Error Level Analysis (ELA) and metadata inspection completed locally.")

    if unverified_count > 0:
        what_is_uncertain.append(f"{unverified_count} signal(s) are ambiguous or unverified — verify before deciding.")
    what_is_uncertain.extend(url_uncertain)
    what_is_uncertain.extend(media_uncertain)
    if misinfo_score > 0:
        what_is_uncertain.append("Live primary-source fact-check verification was not performed; factual claims remain unverified.")
    if not what_is_uncertain:
        what_is_uncertain.append("Local heuristics cannot inspect live remote page contents or private sender history.")

    limitations = [
        "AEGIS never blindly fetches untrusted URLs from the server, so post-click webpage contents are not scanned.",
        "Archetype scores and ELA highlight risk indicators — treat them as uncalibrated heuristic decision support, not absolute proof.",
    ]

    if primary_archetype:
        primary_threat = ARCHETYPE_LABELS[primary_archetype]
    elif media_score >= 18:
        primary_threat = "Potential Media Manipulation"
    elif misinfo_score >= 15:
        primary_threat = "Unverified / Misinformation Claim"
    elif text_score >= 18:
        primary_threat = "Suspicious / Evasive Text Signals"
    else:
        primary_threat = "Low-Signal / Ambiguous Content"

    if band == "critical":
        summary = f"High-risk {primary_threat} indicators ({risk_score}/100, range {ci_low}–{ci_high}). Pause before acting."
    elif band == "elevated":
        summary = f"Elevated risk signals matching {primary_threat} ({risk_score}/100, range {ci_low}–{ci_high})."
    elif band == "guarded":
        summary = f"Guarded / mixed signals ({risk_score}/100, range {ci_low}–{ci_high}). Verify independently before trusting."
    else:
        summary = f"No strong Top-5 scam markers matched ({risk_score}/100, range {ci_low}–{ci_high}). Absence of flags is not proof of safety."

    plain_explanation = (
        f"Primary assessment: {primary_threat}. "
        f"Observed {observed_count} concrete flag(s) and {unverified_count} unverified cue(s). "
        f"Uncertainty is {uncertainty_level} (±{margin} points), so read this as a heuristic range (not a probability) instead of a binary Safe/Unsafe verdict."
    )

    for highlight in highlights:
        highlight.start = len((request.text or "")[:highlight.start].encode("utf-16-le")) // 2
        highlight.end = len((request.text or "")[:highlight.end].encode("utf-16-le")) // 2

    label_seed = primary_threat if primary_threat != "Low-Signal / Ambiguous Content" else "Trust Scan Report"
    return AnalyzeResponse(
        analysis_id=str(uuid.uuid4()),
        risk_score=risk_score,
        risk_band=band,
        primary_threat=primary_threat,
        primary_archetype=primary_archetype,
        scam_archetypes=ranked_archetypes,
        upi_signals=upi_signals,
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
        next_steps=_build_next_steps(band, primary_archetype, has_url, has_media, bool(upi_signals)),
        llm=LlmMeta(),
        recommended_vault_label=f"{label_seed} ({risk_score}/100)",
        analyzed_inputs={"text": has_text, "url": has_url or bool(upi_signals), "media": has_media},
    )
