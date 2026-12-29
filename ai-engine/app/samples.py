from __future__ import annotations

from typing import Dict, List

DEMO_SAMPLES: List[Dict[str, str]] = [
    {
        "id": "kyc-phishing",
        "title": "Urgent Bank KYC SMS",
        "kind": "Scam + URL",
        "description": "Classic urgency + impersonation + credential harvest + lookalike domain.",
        "text": (
            "FINAL NOTICE: Your HDFC Bank KYC expired today! Your account will be suspended within 2 hours. "
            "Verify your identity and enter your OTP immediately at https://hdfc-kyc-verify.support/login?update=1 "
            "Do not tell anyone or call branch staff until verification completes."
        ),
        "url": "https://hdfc-kyc-verify.support/login?update=1",
    },
    {
        "id": "crypto-lookalike",
        "title": "Lookalike Crypto Claim Link",
        "kind": "Phishing URL",
        "description": "Punycode/shortener-free brand spoofing with financial lure.",
        "text": (
            "Guaranteed return! Claim your unclaimed refund in USDT — connect your wallet with your 12-word "
            "recovery phrase on the portal below. DM me on Telegram for VIP access."
        ),
        "url": "http://binance-airdrop-claim.xyz/wallet/verify",
    },
    {
        "id": "ambiguous-claim",
        "title": "Viral Unsourced Health Claim",
        "kind": "Misinformation / High Uncertainty",
        "description": "Shows how AEGIS separates unverified claims from proven scams with wide uncertainty bounds.",
        "text": (
            "According to a leaked study, 92% of doctors say this miracle cure reverses memory loss in 3 days! "
            "Mainstream media won't tell you this — share before they delete it."
        ),
        "url": "",
    },
    {
        "id": "benign-notice",
        "title": "Normal Campus Event Notice",
        "kind": "Low-Risk Baseline",
        "description": "Baseline contrast showing how clean content stays low-risk while still noting limitations.",
        "text": (
            "Hey team, reminder that the CodeSolstice '26 demo rehearsal is in Room 204 at 4:00 PM today. "
            "Bring your laptop chargers and updated slide PDFs."
        ),
        "url": "https://github.com",
    },
]
