from __future__ import annotations

from typing import Dict, List

DEMO_SAMPLES: List[Dict[str, str]] = [
    {
        "id": "phishing-kyc",
        "title": "1. Bank KYC Phishing SMS",
        "kind": "Phishing & Impersonation",
        "description": "Urgency + OTP harvest + lookalike domain.",
        "text": (
            "FINAL NOTICE: Your HDFC Bank KYC expired today! Your account will be suspended within 2 hours. "
            "Verify your identity and enter your OTP immediately at https://hdfc-kyc-verify.support/login?update=1 "
            "Do not tell anyone or call branch staff."
        ),
        "url": "https://hdfc-kyc-verify.support/login?update=1",
    },
    {
        "id": "investment-crypto",
        "title": "2. Guaranteed Crypto Return",
        "kind": "Investment & Crypto Fraud",
        "description": "Unrealistic daily ROI + wallet connect drain.",
        "text": (
            "Join our VIP trading group! 25% daily return — guaranteed profit, risk-free trading in USDT. "
            "Connect your wallet for the airdrop claim and share your 12-word recovery phrase to unlock your withdrawal."
        ),
        "url": "http://binance-airdrop-claim.xyz/wallet/verify",
    },
    {
        "id": "fake-ecommerce",
        "title": "3. Fake Flash-Sale Store",
        "kind": "Fake E-Commerce",
        "description": "90% off copycat storefront + prepaid-only demand.",
        "text": (
            "Clearance sale - today only! 92% OFF — iPhone 16 for ₹2999! Only 2 left in stock. "
            "COD not available, prepaid only with no returns or refunds. Pay directly to UPI or buy gift cards."
        ),
        "url": "https://amazon-clearance-deals.shop/checkout",
    },
    {
        "id": "job-task-scam",
        "title": "4. Telegram Paid-Task Trap",
        "kind": "Job & Task Scam",
        "description": "Easy daily-pay lure + upfront task recharge fee.",
        "text": (
            "Work from home, no experience needed! Earn ₹5,000 per day — like YouTube videos and rate hotels on Telegram. "
            "Pay a refundable registration fee to unlock your prepaid task and withdraw salary commission."
        ),
        "url": "https://bit.ly/daily-task-bonus",
    },
    {
        "id": "ato-bec",
        "title": "5. Vendor Invoice Reroute (BEC)",
        "kind": "ATO & BEC",
        "description": "Urgent bank-detail swap from spoofed executive.",
        "text": (
            "Are you at your desk? - CFO. Please process this wire today for the overdue invoice. "
            "Use our updated bank details / new beneficiary account immediately and keep this confidential."
        ),
        "url": "",
    },
    {
        "id": "quishing-upi",
        "title": "6. UPI Refund QR (Quishing)",
        "kind": "Quishing + UPI",
        "description": "Deceptive 'receive cashback' UPI payment intent.",
        "text": "Scan this QR code right away to receive your ₹2,500 cashback refund directly to your bank!",
        "url": "upi://pay?pa=refund-desk@ybl&pn=Cashback%20Refund%20Team&am=7500&tn=Claim%20Instant%20Refund",
    },
]
