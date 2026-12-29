from __future__ import annotations

from typing import Dict, List

DEMO_SAMPLES: List[Dict[str, str]] = [
    {
        "id": "phishing-sms",
        "title": "Phishing SMS",
        "kind": "Phishing & Impersonation",
        "description": "Urgent OTP request with lookalike URL.",
        "text": "FINAL NOTICE: Your bank KYC expired today. Share your OTP immediately at https://kyc-verify-portal.support/login",
        "url": "https://kyc-verify-portal.support/login",
    },
    {
        "id": "upi-quishing",
        "title": "UPI QR Request",
        "kind": "Quishing + UPI",
        "description": "Payment intent disguised as a refund.",
        "text": "Scan this QR code to claim your instant refund.",
        "url": "upi://pay?pa=refund-desk@ybl&pn=Refund%20Desk&am=5000&tn=Claim%20Refund",
    },
]
