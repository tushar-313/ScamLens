# AEGIS VAULT

**Dual-Layer Zero-Trust Protection** · Team Apex! · CodeSolstice '26

AEGIS VAULT is a hackathon prototype exploring a changing PIN keypad and a client-encrypted secret vault designed around post-quantum key encapsulation.

## Status

| Area                                                                 | Status                                             |
| -------------------------------------------------------------------- | -------------------------------------------------- |
| React startup, Express and FastAPI health endpoints                  | Scaffolded                                         |
| Isolated browser cryptographic foundation and browser checks         | Implemented and tested in supported local browsers |
| Authentication, vault integration, keypad, privacy guard, experiment | Planned                                            |

This scaffold is not a secure vault. Do not store real secrets yet.

## Services and setup

Requirements: Node.js 20.19+ or 22.12+, npm, Python 3.9+.

```bash
npm install
npm run dev:frontend
npm run dev:backend
python3 -m venv ai-engine/.venv
ai-engine/.venv/bin/python -m pip install -r ai-engine/requirements.txt
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000
```

The frontend runs at `http://localhost:5173`, backend health at `http://localhost:3001/health`, and AI health at `http://localhost:8000/health`. Copy each service's `.env.example` to `.env` when configuration is needed. Run `npm run build`, `npm run lint`, and `npm run format:check` for checks.

Run `npm run test -w frontend` for isolated crypto tests. For real-browser checks, install Playwright browsers with `npx playwright install chromium webkit` from `frontend/`, then run `npm run test:browser -w frontend`. Firefox is configured separately with `npm run test:browser:firefox -w frontend`; its Playwright browser did not launch on the current macOS test machine. Browser checks use only disposable test material and do not connect to the vault API.

See [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [cryptography](docs/CRYPTOGRAPHY.md), [API contracts](docs/API_SPECIFICATION.md), [development plan](docs/DEVELOPMENT_PLAN.md), and [contributions](docs/CONTRIBUTIONS.md).
