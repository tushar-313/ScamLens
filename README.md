# AEGIS TRUST

**Digital Trust & Risk Assistant · Post-Quantum Evidence Vault** · Team Apex! · CodeSolstice '26 (NSUT Delhi)

AEGIS TRUST helps users inspect suspicious **messages/claims**, **URLs**, and **screenshots/media** with **inline evidence highlights**, **calibrated uncertainty bounds** (separating observed red flags from unverified cues), and **practical next steps**.

Its signature edge integrates the existing **AEGIS VAULT** module: client-side **ML-KEM-768 + AES-256-GCM + SHA3-256** encryption signed with **ML-DSA-65** (NIST FIPS 203 & 204) to seal tamper-evident evidence reports and secrets.

## Status

| Area                                                                        | Status |
| --------------------------------------------------------------------------- | ------ |
| Trust Assistant UI (text highlights, URL forensics, ELA heatmap, playbook)  | Built  |
| Trust Gateway API (URL signals, SSRF-safe RDAP, EXIF/magic bytes, SHA3-256) | Built  |
| FastAPI AI Engine (deterministic scoring, ELA forensics, optional LLM hook) | Built  |
| PQC Evidence Vault (live browser sandbox + PostgreSQL keyset/record API)    | Built  |

## Run Locally

Requirements: Node.js 20.19+ or 22.12+, npm, Python 3.9+. PostgreSQL 16+ is **optional** (only needed for persistent accounts and server-stored PQC Vault records; Trust Assistant scans and the live PQC Browser Sandbox work with zero database setup).

```bash
npm install
python3 -m venv ai-engine/.venv
ai-engine/.venv/bin/python -m pip install -r ai-engine/requirements.txt
```

Start the three services in separate terminals:

```bash
# 1. FastAPI AI Engine (http://127.0.0.1:8000)
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000

# 2. Trust Gateway Backend (http://127.0.0.1:3001)
npm run dev:backend

# 3. Frontend UI (http://127.0.0.1:5173)
npm run dev:frontend
```

### Optional Configuration

- **Persistent PQC Vault + Auth:** Start PostgreSQL 16+, copy `backend/.env.example` to `backend/.env`, set `DATABASE_URL`, and restart `npm run dev:backend` (migrations run automatically on startup).
- **Optional LLM Enrichment:** Set `GEMINI_API_KEY` or `OPENAI_API_KEY` (and optional `LLM_MODEL`) before starting `ai-engine`. If unset, the engine runs 100% locally with deterministic detectors and Pillow/NumPy ELA forensics.
- **RDAP Lookup:** Enabled by default (`ENABLE_RDAP_LOOKUP=true` in backend); set to `false` for fully offline demos.

## Verification

```bash
npm run build
npm run lint
npm run test -w frontend
npx tsx --test backend/tests/trust.test.ts backend/tests/errors.test.ts
cd ai-engine && .venv/bin/python -m unittest discover -s tests -v
```

For full PostgreSQL auth/vault integration tests (disposable `*_test` DB only):

```bash
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test -w backend
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test:auth:e2e -w frontend
```

See [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [cryptography](docs/CRYPTOGRAPHY.md), [API contracts](docs/API_SPECIFICATION.md), [development plan](docs/DEVELOPMENT_PLAN.md), and [contributions](docs/CONTRIBUTIONS.md).
