# AEGIS TRUST

**Real-Time Anti-Scam Co-Pilot · Post-Quantum Evidence Vault** · Team Apex! · CodeSolstice '26 (NSUT Delhi)

AEGIS TRUST defends against the **Top 5 global online scams** — **Phishing & Impersonation (incl. QR/"quishing")**, **Investment & Crypto Fraud**, **Fake E-Commerce**, **Job & Task Scams**, and **Account Takeover / BEC** — with **inline evidence highlights**, **calibrated uncertainty bounds**, **URL Anatomy X-Ray**, **community-verified SHA3-256 trust lookup**, and a **Chrome extension companion**.

Its signature edge integrates **AEGIS VAULT**: client-side **ML-KEM-768 + AES-256-GCM + SHA3-256** encryption and offline **ML-DSA-65** signed `.aegis.json` proof cards (NIST FIPS 203 & 204).

## What's Inside

| Module                                                             | Purpose                                                                      |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------- |
| **Web App (`frontend/`)**                                          | Top-5 Scam Analyzer, QR/UPI Quishing Scanner, URL X-Ray, Community Ledger    |
| **PQC Edge (`frontend/src/features/vault/`)**                      | `.aegis.json` Proof Card sign/verify/tamper-test + ML-KEM-768/ML-DSA-65 Vault |
| **Trust Gateway (`backend/`)**                                     | URL/RDAP signals, magic-byte/EXIF inspector, SHA3-256 Community Lookup API   |
| **AI Engine (`ai-engine/`)**                                       | Top-5 archetype scoring, UPI parser, Unicode/jailbreak trap, ELA forensics   |
| **Browser Extension (`extension/`)**                               | Loadable Chrome MV3 popup + right-click "Inspect with AEGIS TRUST" menu      |

## Run Locally (Zero DB Needed for Demo)

```bash
# Terminal 1 — AI Engine (http://127.0.0.1:8000)
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — Trust Gateway Backend (http://127.0.0.1:3001)
npm run dev:backend

# Terminal 3 — Frontend UI (http://127.0.0.1:5173)
npm run dev:frontend
```

Load the Chrome extension companion: open `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select `extension/`.

### Optional Setup

- **Persistent PQC Vault + Auth:** Start PostgreSQL 16+, copy `backend/.env.example` to `backend/.env`, set `DATABASE_URL`, and restart `npm run dev:backend`.
- **Optional LLM Enrichment:** Set `GEMINI_API_KEY` or `OPENAI_API_KEY` before starting `ai-engine`.

## Verification

```bash
npm run build
npm run lint
npm run test -w frontend
npx tsx --test backend/tests/trust.test.ts backend/tests/errors.test.ts
cd ai-engine && .venv/bin/python -m unittest discover -s tests -v
```
