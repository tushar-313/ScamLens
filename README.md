# AEGIS VAULT

**Dual-Layer Zero-Trust Protection** · Team Apex! · CodeSolstice '26

AEGIS VAULT is a hackathon prototype exploring a changing PIN keypad and a client-encrypted secret vault designed around post-quantum key encapsulation.

## Status

| Area                                                                  | Status                                             |
| --------------------------------------------------------------------- | -------------------------------------------------- |
| React startup, Express and FastAPI health endpoints                   | Scaffolded                                         |
| Isolated browser cryptographic foundation and browser checks          | Implemented and tested in supported local browsers |
| PostgreSQL-backed account authentication, lifecycle, and browser view | Implemented and tested locally                     |
| Vault integration, keypad, privacy guard, experiment                  | Planned                                            |

This scaffold is not a secure vault. Do not store real secrets yet.

## Services and setup

Requirements: Node.js 20.19+ or 22.12+, npm, Python 3.9+, and PostgreSQL 16+ for the account API.

```bash
npm install
npm run dev:frontend
npm run migrate -w backend
npm run dev:backend
python3 -m venv ai-engine/.venv
ai-engine/.venv/bin/python -m pip install -r ai-engine/requirements.txt
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000
```

Before starting the backend, provision a local PostgreSQL database and user, copy `backend/.env.example` to `backend/.env`, and set its `DATABASE_URL`. Backend startup also applies pending migrations. The frontend runs at `http://127.0.0.1:5173`, backend health at `http://127.0.0.1:3001/health`, and AI health at `http://127.0.0.1:8000/health`. The development mail adapter writes private verification messages to ignored `backend/.dev-mail/`; open the link there to complete email verification in the browser. Run `npm run build`, `npm run lint`, and `npm run format:check` for checks.

Authentication integration tests require a disposable PostgreSQL database whose name ends in `_test`: `TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test -w backend`. They migrate and truncate its account tables. Run `npm run typecheck:test -w backend` for test TypeScript checks. Never point `TEST_DATABASE_URL` at a real account database.

With that disposable database running, `TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test:auth:e2e -w frontend` runs the browser registration → verification → login → logout flow in Chromium. It uses a disposable account and removes its development message afterward.

Run `npm run test -w frontend` for isolated crypto tests. For real-browser checks, install Playwright browsers with `npx playwright install chromium webkit` from `frontend/`, then run `npm run test:browser -w frontend`. Firefox is configured separately with `npm run test:browser:firefox -w frontend`; its Playwright browser did not launch on the current macOS test machine. Browser checks use only disposable test material and do not connect to the vault API.

See [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [cryptography](docs/CRYPTOGRAPHY.md), [API contracts](docs/API_SPECIFICATION.md), [development plan](docs/DEVELOPMENT_PLAN.md), and [contributions](docs/CONTRIBUTIONS.md).
