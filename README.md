# ScamLens

**From a suspicious link to a verified, tamper-proof report.**

ScamLens is a local-first anti-scam co-pilot and post-quantum evidence vault. It inspects suspicious messages, URLs, `upi://pay` QR codes, and screenshots — returning **highlighted evidence**, **calibrated uncertainty bounds**, and **actionable next steps** — and lets users seal findings into client-side **NIST FIPS 203/204** (`ML-KEM-768` / `ML-DSA-65`) encrypted records or offline-verifiable `.aegis.json` proof cards.

![ScamLens Landing Page](docs/screenshots/landing-hero-v2.jpg)

---

## Features

- **Multi-Modal Scanner** — Paste text, URLs, or `upi://pay` intents; decode QR codes locally (`jsQR`); or upload screenshots (up to 5 MB) for magic-byte, EXIF/AI-marker, and JPEG **Error Level Analysis (ELA)** checks.
- **Top-5 Scam Detection** — Flags *Phishing & Impersonation*, *Investment & Crypto Fraud*, *Fake E-Commerce*, *Job & Task Scams*, and *ATO & BEC*, plus misinformation cues and Unicode/jailbreak evasion.
- **Explainable Scores & Uncertainty** — Returns a `0–100` risk score with `[confidence_low, confidence_high]` bounds that widen honestly when live signals are missing.
- **URL Anatomy X-Ray** — Defangs links (`hxxps://`, `[.]`) and breaks down lookalike brands, punycode (`xn--`), risky TLDs, IPs, shorteners, and optional SSRF-safe RDAP domain age. Never blindly fetches untrusted URLs.
- **Community Trust Ledger** — Privacy-preserving `SHA3-256` lookup/reporting for domains and UPI handles, paired with a curated **Watch List**.
- **Private Evidence Vault & Proof Cards** — Client-side `ML-KEM-768` + `AES-256-GCM` + `ML-DSA-65` encryption, 24-word BIP-39 recovery, and offline `.aegis.json` proof verification with tamper detection.
- **Report a Cybercrime** — Guided India reporting channels (**`1930`** / **`cybercrime.gov.in`**) with private summary export and Save-to-Vault handoff.
- **Chrome Extension (MV3)** — Right-click **Inspect with ScamLens** on selected text/links with automatic offline fallback.

| Scanner | Community Lookup | Private Vault |
| :---: | :---: | :---: |
| ![Scanner](docs/screenshots/scanner-v2.jpg) | ![Community Lookup](docs/screenshots/community-lookup-v2.jpg) | ![Private Vault](docs/screenshots/pqc-vault-v2.jpg) |

| Scam Trends | Report a Crime | Chrome Extension |
| :---: | :---: | :---: |
| ![Scam Trends](docs/screenshots/scam-trends.jpg) | ![Report a Crime](docs/screenshots/report-crime.jpg) | ![Chrome Extension](docs/screenshots/chrome-extension.png) |

---

## Architecture

PostgreSQL is **optional** — scanning, QR decoding, community lookup, `.aegis.json` proof verification, and local PQC round-trips work without a database.

```mermaid
flowchart LR
    UI["Frontend (React + Vite)\n+ Chrome Extension (MV3)"] --> GW["Trust Gateway\nNode/Express :3001"]
    GW --> AI["AI Engine\nFastAPI :8000"]
    GW -.->|"optional"| PG[("PostgreSQL 16+")]
    GW -.->|"public hosts"| RDAP["RDAP Lookup"]
    AI -.->|"optional"| LLM["Groq (GPT-OSS-120B)\n→ Gemini fallback"]
```

---

## Quick Start

**Prerequisites:** Node.js `20.19+` / `22.12+` (or `24 LTS`), Python `3.11+`, and optional PostgreSQL `16+`.

```bash
# 1. Install dependencies
npm install
python3 -m venv ai-engine/.venv
ai-engine/.venv/bin/python -m pip install -r ai-engine/requirements.txt

# 2. Run all three services (separate terminals from repo root)
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000
npm run dev:backend
npm run dev:frontend
```

Open **`http://127.0.0.1:5173`**.

### Optional: Persistent Accounts & Vault (PostgreSQL)

```bash
cp backend/.env.example backend/.env   # set DATABASE_URL
npm run dev:backend                    # runs migrations 001–004 automatically
```

### Optional: Hybrid AI Enrichment (Groq → Gemini)

Set `GROQ_API_KEY` (primary, `openai/gpt-oss-120b`) and optionally `GEMINI_API_KEY` (fallback, `gemini-3.5-flash-lite`) in `ai-engine/.env` or the process environment. Falls back cleanly to the deterministic local engine if unset or unreachable.

### Chrome Extension

Open `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select [`extension/`](extension).

---

## Environment Variables

| Service | Key | Default | Purpose |
| --- | --- | --- | --- |
| **Frontend** | `VITE_API_BASE_URL` | `http://127.0.0.1:3001` (dev) | Gateway API base URL. |
| **Backend** | `HOST` / `PORT` | `127.0.0.1` / `3001` | Server bind address. |
| **Backend** | `FRONTEND_ORIGIN` | `http://127.0.0.1:5173` | Exact allowed CORS/CSRF origin (HTTPS in prod). |
| **Backend** | `AI_ENGINE_URL` | `http://127.0.0.1:8000` | FastAPI engine URL. |
| **Backend** | `ENABLE_RDAP_LOOKUP` | `true` | SSRF-safe domain-age lookup. |
| **Backend** | `TRUST_PROXY_HOPS` | `0` | Reverse proxy hop count (`1` behind single Nginx). |
| **Backend** | `DATABASE_URL` | *(optional)* | PostgreSQL connection string for Auth & Vault. |
| **AI Engine** | `GROQ_API_KEY` | *(optional)* | Primary Groq key (`GPT_OSS_MODEL=openai/gpt-oss-120b`). |
| **AI Engine** | `GEMINI_API_KEY` | *(optional)* | Fallback Gemini key (`GEMINI_MODEL=gemini-3.5-flash-lite`). |
| **AI Engine** | `LLM_TIMEOUT_SECONDS` | `8` | Per-provider timeout (`2–20s`). |

---

## Testing

```bash
npm run build && npm run lint          # Build & lint frontend + backend
npm run test -w frontend               # PQC crypto unit tests (FIPS 203/204 vectors)
cd ai-engine && .venv/bin/python -m unittest discover -s tests -v
npm run test:trust:e2e -w frontend     # Playwright Scanner/QR E2E

# Database integration & auth E2E (use a disposable *_test database only!)
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test -w backend
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test:auth:e2e -w frontend
```

---

## Project Layout

```text
frontend/     React + Vite + Tailwind web app, PQC crypto, Playwright E2E, vercel.json
backend/      Express gateway, Argon2id auth, Vault CRUD, PostgreSQL migrations (001–004)
ai-engine/    FastAPI detectors, UPI/Unicode checks, Pillow/NumPy ELA, Groq/Gemini enricher
extension/    Manifest V3 Chrome companion extension
deploy/       Nginx config, systemd units & env templates (see deploy/DEPLOYMENT.txt)
docs/         Detailed architecture, API, cryptography & threat-model docs
qa/           QA reports & live_check.py
```

---

## Security Notes & Limitations

- Untrusted URLs are **never** fetched server-side; RDAP rejects IPs and private/local hosts.
- Community lookup ledger is in-memory and resets on gateway restart.
- Risk scores and ELA heatmaps are advisory decision-support signals, not legal proof.

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [API Spec](docs/API_SPECIFICATION.md) · [Cryptography](docs/CRYPTOGRAPHY.md) · [Threat Model](docs/THREAT_MODEL.md) · [Deployment](deploy/DEPLOYMENT.txt) · [Chrome Extension](extension/README.md) · [Contributions](docs/CONTRIBUTIONS.md)

© 2026 ScamLens. Always verify high-stakes requests independently.
