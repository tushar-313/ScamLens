# Aegis Trust

**From a Suspicious Link to Verified, Tamper-Proof Report.**

Aegis Trust is a local-first anti-scam co-pilot and post-quantum evidence vault. It inspects suspicious messages, URLs, QR payment codes (`upi://pay`), and screenshots — surfacing **highlighted evidence**, **calibrated uncertainty bounds**, and **actionable next steps** instead of a blunt `SAFE / UNSAFE` stamp — and lets users seal findings into client-side **NIST FIPS 203/204** encrypted records or offline-verifiable `.aegis.json` proof cards.

![Aegis Trust Landing Page](docs/screenshots/landing-hero.jpg)

---

## Table of Contents

- [Why Aegis Trust?](#why-aegis-trust)
- [Visual Walkthrough](#visual-walkthrough)
- [Top 5 Global Scam Archetypes Covered](#top-5-global-scam-archetypes-covered)
- [System Architecture](#system-architecture)
- [End-to-End Inspection Pipeline](#end-to-end-inspection-pipeline)
- [Risk Scoring & Uncertainty Calibration](#risk-scoring--uncertainty-calibration)
- [Multi-Modal Detection Modules](#multi-modal-detection-modules)
- [Community-Verified SHA3-256 Trust Ledger](#community-verified-sha3-256-trust-ledger)
- [Post-Quantum Evidence Vault & Proof Cards](#post-quantum-evidence-vault--proof-cards)
- [Account Lifecycle & Database Schema](#account-lifecycle--database-schema)
- [Chrome Extension Companion (MV3)](#chrome-extension-companion-mv3)
- [Security Design & Threat-Model Boundaries](#security-design--threat-model-boundaries)
- [API Reference](#api-reference)
- [Repository Structure](#repository-structure)
- [Running Locally](#running-locally)
- [Environment Variables](#environment-variables)
- [Testing & Verification](#testing--verification)
- [Current Limitations](#current-limitations)
- [Additional Documentation](#additional-documentation)

---

## Why Aegis Trust?

Most consumer scam checkers fail in two ways:

1. **Opaque binary verdicts:** Labeling a message or link simply `SAFE` or `UNSAFE` hides the underlying cues, exaggerates certainty when live evidence is missing, and fails to teach users how to verify independently.
2. **Ephemeral, mutable outputs:** When users do encounter fraud, screenshots and copy-pasted risk summaries can be altered easily — and storing sensitive evidence on a standard server exposes plaintext data.

Aegis Trust addresses both problems with a **two-part workflow**:

| Principle | How Aegis Trust Implements It |
| --- | --- |
| **Explainable evidence** | Inline character-span highlights on the pasted text, URL Anatomy X-Ray breakdown, and distinct cards separating **observed signals** from **unverified cues**. |
| **Calibrated uncertainty** | Every scan returns a point score (`0–100`) **plus** an uncertainty band (`[confidence_low, confidence_high]`) that widens honestly when inputs are sparse, RDAP is skipped, EXIF is missing, or claims are unverifiable. |
| **Zero blind URL egress** | The server never blindly fetches untrusted URLs. Links are defanged (`hxxps://`, `[.]`) and inspected syntactically; only optional SSRF-safe RDAP domain-age lookups are performed on valid public hostnames. |
| **Post-quantum integrity** | Reports can be sealed client-side with `ML-KEM-768` + `AES-256-GCM` + `SHA3-256` and signed with `ML-DSA-65`, or exported as portable `.aegis.json` proof cards verifiable offline in the browser. |
| **Theme & accessibility** | Pure white (`#ffffff`) default theme with a top-right → bottom-left diagonal circular View Transitions reveal into obsidian dark mode, keyboard focus rings, and `prefers-reduced-motion` support. |

---

## Visual Walkthrough

### 1. Landing Page & Live Gateway Preview

The landing page pairs a crisp split editorial hero with a live status card reflecting the real backend gateway state (`ONLINE`/`READY`, `ELA + EXIF ready`, defanged URL inspector, and active cryptographic suite).

![Aegis Trust Landing Hero](docs/screenshots/landing-hero.jpg)

Below the hero, the **Foundational Pillars** section links directly into each core workspace tab, followed by a subtle neutral CTA strip and a high-contrast obsidian anchor footer.

![Aegis Trust Foundational Pillars and Footer](docs/screenshots/landing-pillars.jpg)

### 2. Multi-Modal Scanner

The Scanner accepts **free-form text** (SMS, email, WhatsApp, job offer, invoice, or factual claim), **URLs or `upi://pay` payment intents**, **QR code images / webcam frames** (decoded locally with `jsQR`), and **screenshots/photos** (up to 5 MB for magic-byte, metadata, and ELA forensics). Two compact optional example chips (`Phishing SMS`, `UPI QR Request`) let you test the pipeline immediately.

![Aegis Trust Scanner](docs/screenshots/scanner.jpg)

### 3. Community-Verified Trust Lookup

A privacy-preserving lookup and reporting ledger backed by normalized **SHA3-256** hashes. The ledger starts completely clean with no fabricated seed counts — users look up or report domains and UPI handles directly, or flag an indicator straight from Scanner results.

![Aegis Trust Community Lookup](docs/screenshots/community-lookup.jpg)

### 4. Post-Quantum Evidence Vault & Proof Card Verifier

Combines three capabilities inside one tab:
1. **Signed Proof Card Verifier (`.aegis.json`)** — exports any scanned report with a `SHA3-256` digest and `ML-DSA-65` signature, verifies offline, and includes a 1-click **Test tamper** button that modifies `risk_score` to demonstrate immediate verification failure.
2. **Local Round-Trip Encryption Check** — runs ephemeral `ML-KEM-768` + `AES-256-GCM` + `ML-DSA-65` encapsulation, encryption, signing, verification, and decryption in memory without requiring PostgreSQL.
3. **Persistent Encrypted Vault** — PostgreSQL-backed account access, 24-word BIP-39 recovery wrapping, and ciphertext-only signed record storage.

![Aegis Trust PQC Vault](docs/screenshots/pqc-vault.jpg)

---

## Top 5 Global Scam Archetypes Covered

The FastAPI AI engine (`ai-engine/app/detectors.py`) scores every input across five core real-world fraud categories and ranks the closest match:

| Archetype Key | Display Label | Signals Inspected |
| --- | --- | --- |
| `phishing_impersonation` | **Phishing & Impersonation** | Artificial urgency, OTP/PIN/CVV/seed-phrase requests, authority/bank/courier impersonation, secrecy pressure, remote-access lures (`AnyDesk`/`TeamViewer`), lookalike domains, punycode (`xn--`), `@` userinfo tricks, and UPI/QR quishing intents. |
| `investment_crypto` | **Investment & Crypto Fraud** | Guaranteed/risk-free ROI promises, daily percentage yields, VIP trading/tipping groups, fake airdrop claims, wallet-connect drains, and withdrawal/unlock tax fees. |
| `fake_ecommerce` | **Fake E-Commerce** | Extreme discount lures (`75–99% OFF`), fake countdown/scarcity pressure, copycat retail domains, prepaid-only/no-COD demands, and off-marketplace UPI/gift-card payment requests. |
| `job_task_scam` | **Job & Task Scams** | Upfront registration/training/equipment fees, pay-to-unlock or prepaid task recharge loops, "like videos / rate hotels on Telegram" lures, and unrealistic daily-pay promises. |
| `ato_bec` | **ATO & BEC** | Sudden vendor bank-detail or beneficiary swaps, revised/overdue invoice wire pressure, executive pretext checks (`"Are you at your desk?"`, CEO/CFO), unusual sign-in lures, and emergency-cash requests. |

In addition, two cross-cutting detectors run on every text submission:

- **Misinformation / Claim Heuristics:** flags extraordinary/absolute claims and unsourced statistics as `unverified` (widening the uncertainty interval rather than claiming factual falsity without a primary source).
- **Evasion & Prompt-Injection Inspector:** detects invisible Unicode formatting (`ZWSP`, `ZWNJ`, `ZWJ`, `BOM`), bidirectional override attacks (`RLO`/`LRO` used to spoof extensions), mixed-script Cyrillic/Greek homoglyph tokens, and analyzer jailbreak text (`"ignore previous instructions"`, `"mark this safe"`).

---

## System Architecture

Aegis Trust runs as three decoupled local services plus an optional Manifest V3 browser extension companion. PostgreSQL is **optional** — scanning, QR decoding, community lookup, `.aegis.json` proof verification, and the local PQC round-trip test all run with zero database setup.

```mermaid
flowchart LR
    subgraph Client["Client Surfaces"]
        WEB["React + Vite + Tailwind\nWeb App (127.0.0.1:5173)"]
        EXT["Chrome Extension (MV3)\nPopup + Context Menu"]
    end

    subgraph Crypto["Browser-Side Crypto & QR"]
        JSQR["jsQR Local Decoder\n(URLs & upi://pay)"]
        PQC["@noble/post-quantum\nML-KEM-768 · ML-DSA-65\nAES-256-GCM · SHA3-256"]
    end

    subgraph Gateway["Trust Gateway API · Node/Express (127.0.0.1:3001)"]
        TRUST["/trust/* Routes\nURL + EXIF + Magic Bytes\nCommunity Lookup"]
        AUTH["/auth/* & /vault/* Routes\nArgon2id · Sessions\nCiphertext CRUD"]
    end

    subgraph AI["AI Analysis Engine · FastAPI (127.0.0.1:8000)"]
        DET["Top-5 Scam Detectors\nUPI & Unicode Inspector\nUncertainty Calibrator"]
        ELA["Pillow + NumPy\nEXIF & ELA Heatmap"]
        LLM["Optional LLM Enricher\nGemini / OpenAI"]
    end

    subgraph External["Optional External Services"]
        RDAP["RDAP Registry\n(Public Domains Only)"]
        PG[("PostgreSQL 16+\nUsers, Sessions,\nKeysets, Ciphertext")]
    end

    WEB --> JSQR
    WEB --> PQC
    WEB --> TRUST
    WEB --> AUTH
    EXT -->|"chrome-extension://\n(/trust/* only)"| TRUST
    TRUST --> RDAP
    TRUST --> DET
    DET --> ELA
    DET -.->|"if API key set"| LLM
    AUTH -.->|"optional"| PG
```

---

## End-to-End Inspection Pipeline

Every scan moves through deterministic extraction, forensic analysis, optional LLM phrasing refinement, and SHA3-256 community correlation before returning a unified Trust Briefing.

```mermaid
sequenceDiagram
    actor User
    participant UI as Web App / Extension
    participant GW as Trust Gateway (Node :3001)
    participant RDAP as RDAP Lookup
    participant AI as FastAPI Engine (:8000)
    participant CL as SHA3-256 Ledger

    User->>UI: Paste text, URL, UPI QR image, or screenshot
    opt QR Code Input
        UI->>UI: Decode QR locally via jsQR (no upload)
    end
    UI->>GW: POST /trust/analyze
    GW->>GW: Collect & defang URLs (no blind fetch)
    opt ENABLE_RDAP_LOOKUP=true & public FQDN
        GW->>RDAP: GET rdap.org/domain/{root} (2.5s timeout)
        RDAP-->>GW: Registration date / age in days
    end
    opt Image Uploaded (<= 5 MB)
        GW->>GW: Check magic bytes, dimensions, SHA-256, SHA3-256, EXIF/AI markers
    end
    GW->>AI: POST /analyze (normalized signals + payload)
    AI->>AI: Score Top-5 archetypes, highlights, UPI & Unicode evasion
    opt Image Bytes Present
        AI->>AI: Re-save JPEG Q90, compute ELA residuals & PNG heatmap
    end
    AI->>AI: Compute calibrated [confidence_low, confidence_high]
    opt GEMINI_API_KEY or OPENAI_API_KEY set
        AI->>AI: Refine plain-language summary (strict JSON, timeout)
    end
    AI-->>GW: Structured Trust Briefing
    GW->>CL: Lookup SHA3-256 hashes of URLs & UPI handles
    CL-->>GW: Match counts & status
    GW-->>UI: Briefing + community_matches + gateway metadata
    UI-->>User: Gauge, highlights, URL X-Ray, ELA toggle & checklist
```

> **Graceful Degradation:** If the FastAPI AI engine is offline, the Node Trust Gateway does **not** silently drop requests or pretend the AI engine ran. It returns a clearly labeled degraded briefing (`gateway.engineStatus: "degraded"`) containing URL syntax and file-header checks with widened uncertainty (`±26`).

---

## Risk Scoring & Uncertainty Calibration

Rather than emitting a single unexplained score, `analyze_content()` in `ai-engine/app/detectors.py` combines peak threat severity with corroborating secondary modalities and separately computes a **margin of uncertainty**:

```mermaid
flowchart TD
    IN["Submitted Input\n(Text / URL / UPI / Media)"] --> S1["text_scam_score (0–100)"]
    IN --> S2["url_risk_score (0–100)\nmax(URL, UPI)"]
    IN --> S3["media_manipulation_score (0–100)"]
    IN --> S4["misinformation_risk_score (0–100)"]

    S1 & S2 & S3 & S4 --> SORT["Sort descending:\ns1 >= s2 >= s3 >= s4"]
    SORT --> COMB["combined = s1 + 0.25·s2 + 0.10·s3\n+ 8 if >= 2 scores >= 25\n+ 6 if source_channel == 'qr'"]
    COMB --> CLAMP["Clamp to [0, 100]\n-> risk_score"]

    CLAMP --> B1{"Score Band"}
    B1 -->|"70–100"| C["critical"]
    B1 -->|"45–69"| E["elevated"]
    B1 -->|"20–44"| G["guarded"]
    B1 -->|"0–19"| L["low"]

    IN --> MAR["Uncertainty Margin (8–28)\nbase: 10\n+4 single modality\n+4 per unverified cue (max +12)\n+4 RDAP skipped/unavailable\n+4 missing EXIF / decode limits\n+6 unverified claims dominate"]
    MAR --> CI["confidence_low = max(0, score - margin)\nconfidence_high = min(100, score + margin)"]
```

| Uncertainty Level | Margin (`± points`) | Meaning |
| --- | --- | --- |
| **Low** | `8–12` | Multiple modalities inspected with concrete observed signals. |
| **Moderate** | `13–19` | Single input channel, skipped live checks, or mixed signals. |
| **High** | `20–28` | Sparse input, missing provenance (EXIF/RDAP), or unverified factual claims dominating. |

---

## Multi-Modal Detection Modules

### URL Anatomy X-Ray (`backend/src/trust/url-signals.ts` + `UrlAnatomyXRay.tsx`)

Dissects every link into color-coded structural segments — `[scheme://]`, `[subdomain.]`, `[root domain]`, and `[path/query]` — so attackers cannot hide behind long misleading subdomains. Checks include:

- **Brand lookalike detection** with basic homoglyph normalization (`0→o`, `1→l`, `3→e`, `5→s`, `rn→m`) against common targets (`paypal`, `google`, `microsoft`, `apple`, `amazon`, `flipkart`, `myntra`, `chase`, `sbi`, `hdfc`, `icici`, `axis`, `metamask`, `binance`, `coinbase`, `netflix`, `whatsapp`)
- **Internationalized / Punycode hosts** (`xn--` IDN homograph risk)
- **Deceptive `@` authority syntax**, **raw IPv4/IPv6 hosts**, **non-standard ports**, and **plain `http://`**
- **URL shorteners** (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, `cutt.ly`, etc.) — flagged as `unverified` because destinations are never auto-followed
- **Suspicious/high-abuse TLDs** (`.xyz`, `.top`, `.zip`, `.click`, `.support`, `.shop`, `.loan`, etc.) and **sensitive path terms** (`login`, `verify`, `kyc`, `wallet`, `otp`, `invoice`, `checkout`, `airdrop`)
- **SSRF-safe RDAP domain age lookup** (rejects private hosts, single-label names, `.local`/`.internal`/`.test`, and raw IPs; enforces a 2.5 s timeout)

### QR / Quishing & UPI Payment Inspector (`QrScanner.tsx` + `ai-engine/app/detectors.py`)

- **Browser-local QR decoding** via `jsQR` from either an uploaded screenshot or live webcam stream (explicit camera permission + immediate track teardown on decode or stop).
- **`upi://pay?...` parsing:** extracts payee address (`pa`), payee name (`pn`), amount (`am`), and note (`tn`). Flags refund/cashback/KYC/reward receive lures, high-risk payment notes (`task`, `trading`, `customs`, `police`), and prefilled high amounts (`≥ ₹5,000`).

### Image Metadata & Error Level Analysis (`backend/src/trust/media-signals.ts` + `ai-engine/app/forensics.py`)

- **Magic-byte MIME detection:** identifies JPEG, PNG, GIF, WebP, PDF, and ZIP headers directly from bytes to catch spoofed extensions (`declared_mime !== detected_mime`).
- **Cryptographic digests:** computes both `SHA-256` and `SHA3-256` of every uploaded file in memory.
- **Metadata & provenance markers:** scans EXIF/XMP/PNG info chunks for camera make/model, timestamp drift (`DateTimeOriginal` vs. `ModifyDate`), generative-AI keywords (`midjourney`, `stable diffusion`, `dall-e`, `firefly`, `synthid`, `c2pa`, `comfyui`, etc.), and editing software (`photoshop`, `gimp`, `canva`, `lightroom`, `pixlr`, etc.).
- **Error Level Analysis (ELA):** re-compresses the image at JPEG quality 90 via Pillow/NumPy, measures per-pixel residual `mean`, `std`, `max`, and high-energy pixel ratio, and returns an interactive **ELA heatmap PNG preview** toggle. Explicitly reminds users that ELA highlights compression variation rather than proving forgery on its own.

---

## Community-Verified SHA3-256 Trust Ledger

Implemented in `backend/src/trust/community-store.ts`:

- **Indicator normalization:** URLs collapse to `domain:<root-host>` (stripping `www.`), UPI links/handles collapse to `upi:<payee-address>`.
- **Privacy-preserving hashing:** Only the normalized indicator is hashed via `SHA3-256` (`hashIndicator`) — raw messages and private attachments are never stored in the ledger.
- **No fabricated seed counts:** The ledger starts empty (`totalReports: 0`) and fills solely from user submissions and lookups during the session.
- **Automatic scan enrichment:** Every `POST /trust/analyze` call automatically queries the ledger for extracted URLs and UPI handles and attaches `community_matches` to the response.

---

## Post-Quantum Evidence Vault & Proof Cards

The original vault cryptography (`frontend/src/lib/crypto/` + `backend/src/vault/`) is integrated as the tamper-evident evidence layer inside Aegis Trust.

### Cryptographic Envelope Flow (`v1`)

```mermaid
flowchart TD
    PT["Plaintext Report / Secret\n(<= 16 KiB UTF-8 JSON)"] --> KEM["ML-KEM-768 Encapsulate\n(FIPS 203 · pk 1184 B -> ct 1088 B, ss 32 B)"]
    KEM --> HKDF["HKDF-SHA-256\n(salt 32 B + canonical CBOR info)"]
    HKDF --> AES["AES-256-GCM Encrypt\n(nonce 12 B + canonical CBOR AAD + 16 B tag)"]
    AES --> CORE["Canonical CBOR Record Core\n[header, kemCiphertext, kdfSalt, nonce, ciphertextAndTag]"]
    CORE --> DSA["ML-DSA-65 Sign\n(FIPS 204 · sk 4032 B -> sig 3309 B)\ninput: ['AV-record-sign-v1', core]"]
    DSA --> ENV["Signed Envelope (<= 24 KiB)\nStored as base64url / bytea"]
```

### Exact Key & Artifact Sizes (NIST FIPS 203 / 204)

| Component | Algorithm / Format | Exact Size |
| --- | --- | --- |
| KEM public / secret / ciphertext | `ML-KEM-768` (FIPS 203) | `1,184 B` / `2,400 B` / `1,088 B` |
| DSA public / secret / signature | `ML-DSA-65` (FIPS 204) | `1,952 B` / `4,032 B` / `3,309 B` |
| Keyset fingerprint | `SHA3-256(["AV-keyset-v1", kemPub, dsaPub])` | `32 B` |
| Recovery entropy | 24-word BIP-39 mnemonic | `32 B` |
| Symmetric encryption | `AES-256-GCM` (`12 B` nonce, `16 B` tag) | `256-bit` key |
| Record plaintext / envelope cap | Canonical CTAP2 CBOR | `16 KiB` / `24 KiB` |

### Offline `.aegis.json` Proof Cards (`ProofCardPanel.tsx`)

Exported proof bundles carry:

```json
{
  "payload": {
    "schema": "aegis-proof-v1",
    "analysis_id": "uuid",
    "primary_threat": "Phishing & Impersonation",
    "risk_score": 82,
    "confidence_range": [68, 96],
    "summary": "...",
    "scanned_at": "2026-12-29T...",
    "indicators": ["hxxps://example[.]support/login"]
  },
  "sha3_256": "<hex digest of domain-separated canonical bytes>",
  "dsa_public_key": "<base64url ML-DSA-65 public key>",
  "ml_dsa65_signature": "<base64url ML-DSA-65 signature>",
  "signed_at": "2026-12-29T..."
}
```

Verification recomputes `SHA3-256("AEGIS-TRUST-PROOF-V1\0" || canonicalJSON(payload))` and validates the `ML-DSA-65` signature locally in the browser — modifying even one character fails verification immediately.

---

## Account Lifecycle & Database Schema

PostgreSQL 16+ is used only for persistent accounts and server-stored encrypted vault records. Pending SQL migrations in `backend/migrations/` run automatically on backend startup (guarded by `pg_advisory_lock`).

```mermaid
stateDiagram-v2
    [*] --> registered: POST /auth/register\n(Argon2id hash)
    registered --> registered: POST /auth/login\n(HttpOnly session cookie)
    registered --> key_setup_complete: POST /vault/keyset\n(ML-KEM + ML-DSA public keys\n+ wrapped recovery bundle)
    key_setup_complete --> key_setup_complete: POST/GET/PUT/DELETE\n/vault/records
```

```mermaid
erDiagram
    users ||--o{ sessions : "has"
    users ||--o| vault_keysets : "owns"
    users ||--o{ vault_records : "stores"

    users {
        uuid id PK
        text email_normalized UK
        text password_hash "Argon2id"
        text state "registered | key-setup-complete"
        timestamptz created_at
        timestamptz updated_at
    }
    sessions {
        uuid id PK
        uuid user_id FK
        bytea token_hash UK "32 bytes SHA-256"
        timestamptz expires_at
        timestamptz revoked_at
        timestamptz created_at
    }
    vault_keysets {
        uuid user_id PK,FK
        uuid key_set_id UK
        smallint schema_version "1"
        bytea kem_public_key "1184 bytes"
        bytea dsa_public_key "1952 bytes"
        bytea fingerprint "32 bytes SHA3-256"
        bytea recovery_salt "32 bytes"
        bytea recovery_nonce "12 bytes"
        bytea recovery_ciphertext "16-12288 bytes"
        timestamptz created_at
    }
    vault_records {
        uuid user_id PK,FK
        uuid record_id PK
        bigint revision ">= 1"
        bytea envelope "1-24576 bytes CBOR"
        timestamptz created_at
        timestamptz updated_at
    }
```

---

## Chrome Extension Companion (MV3)

Located in `extension/`, the Manifest V3 companion connects directly to your local Trust Gateway (`http://127.0.0.1:3001/trust/analyze`):

- **Minimal permissions:** `activeTab`, `contextMenus`, `storage`, and `host_permissions` restricted to `http://127.0.0.1:3001/*`.
- **Active-tab scan:** Click the extension icon to inspect the current webpage URL or paste message text.
- **Context menu:** Right-click any selected text or hyperlink on any site and pick **Inspect with AEGIS TRUST**.
- **Offline fallback:** If the local backend is not running, the popup automatically falls back to lightweight local URL/phrase checks.

### Loading the Extension

1. Open `chrome://extensions` (works in Chrome, Edge, and Brave).
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the [`extension/`](extension) folder.

---

## Security Design & Threat-Model Boundaries

| Layer | Control Implemented |
| --- | --- |
| **SSRF protection** | Untrusted URLs are never fetched. RDAP only queries `https://rdap.org/domain/{registrable}` after rejecting IPs, `localhost`, single-label hosts, `.local`, `.internal`, and `.test`, with a `2.5 s` abort timeout. |
| **CORS & CSRF scoping** | `Origin` must exactly match `FRONTEND_ORIGIN` on all routes. `chrome-extension://` origins are permitted **only** on `/trust/*` with credentials disabled — denied (`403`) on `/auth/*` and `/vault/*`. Non-GET/HEAD requests without an `Origin` header are rejected. |
| **Content & body limits** | `8 KB` JSON limit on `/auth`, `32 KB` on `/vault/keyset`, `40 KB` on `/vault/records`, and `7 MB` scoped strictly to `/trust/analyze` (5 MB max decoded media payload). |
| **Password & session security** | Argon2id hashing, HttpOnly session cookies, 32-byte hashed session tokens in PostgreSQL, `Cache-Control: no-store` on `/auth` and `/vault`, and generic startup/error messages that never leak credentials. |
| **Client-side cryptography** | Canonical CTAP2 CBOR encoding with re-encoding equality checks to prevent non-minimal/trailing-byte malleability; temporary secret buffers are zeroed (`.fill(0)`) in `finally` blocks. |
| **Server-side signature checks** | `POST /vault/records` and `PUT /vault/records/:id` verify canonical CBOR shape, account/keyset/fingerprint binding, optimistic `revision` concurrency, and the full `ML-DSA-65` signature before persisting. |

---

## API Reference

### Trust Gateway Backend (`http://127.0.0.1:3001`)

| Method | Path | DB Required | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Service health & `databaseConnected` status. |
| `GET` | `/trust/status` | No | Returns gateway DB status, RDAP flag, and reachable AI engine capabilities. |
| `GET` | `/trust/samples` | No | Returns compact optional example payloads (`Phishing SMS`, `UPI QR Request`). |
| `POST` | `/trust/analyze` | No | Runs URL/RDAP extraction, media inspection, AI engine analysis, and community hash lookup. Rate-limited (`60/min`). |
| `GET` | `/trust/community` | No | Returns aggregate counts and recent anonymized SHA3-256 community records. |
| `POST` | `/trust/community/lookup` | No | Checks a domain, URL, or UPI handle hash against the ledger. |
| `POST` | `/trust/community/report` | No | Submits an anonymized indicator + archetype report (`20/min`). |
| `POST` | `/auth/register` | Yes | Registers a new account with Argon2id password hash. |
| `POST` | `/auth/login` | Yes | Authenticates immediately and sets session cookie. |
| `GET` | `/auth/session` | Yes | Returns active session metadata and account state. |
| `POST` | `/auth/logout` | Yes | Revokes active session. |
| `POST` | `/vault/keyset` | Yes | Registers initial `ML-KEM-768` + `ML-DSA-65` public keys and wrapped recovery bundle. |
| `GET` | `/vault/keyset` | Yes | Retrieves public keys and wrapped recovery envelope. |
| `POST` | `/vault/records` | Yes | Creates revision `1` of a signed, encrypted CBOR envelope. |
| `GET` | `/vault/records` | Yes | Lists encrypted record metadata (`recordId`, `revision`, timestamps). |
| `GET` | `/vault/records/:recordId` | Yes | Retrieves and re-verifies a stored signed record envelope. |
| `PUT` | `/vault/records/:recordId` | Yes | Updates a record with optimistic `expectedRevision` check. |
| `DELETE` | `/vault/records/:recordId` | Yes | Deletes a record with optimistic `expectedRevision` check. |

### FastAPI AI Engine (`http://127.0.0.1:8000`)

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Returns `forensicsEnabled`, `llmEnabled`, and active `llmProvider`. |
| `GET` | `/samples` | Returns optional example payloads. |
| `POST` | `/analyze` | Scores Top-5 scam archetypes, UPI quishing, Unicode/jailbreak evasion, image ELA residuals, uncertainty range, and tailored next steps. |

---

## Repository Structure

```text
aegis_vault/
├── frontend/
│   ├── index.html                        # Pure white default + zero-FOUC theme loader
│   ├── vite.config.ts
│   └── src/
│       ├── App.tsx                       # Landing <-> workspace shell, diagonal theme transition, footer
│       ├── style.css                     # Light/dark semantic tokens, View Transition rules, base scale
│       ├── components/Icons.tsx          # Cohesive inline SVG icon set
│       ├── features/
│       │   ├── landing/LandingPage.tsx   # Split editorial hero, live status card, pillars, CTA
│       │   ├── trust/
│       │   │   ├── TrustAssistant.tsx    # Multi-modal scanner, gauge, highlights, checklist
│       │   │   ├── QrScanner.tsx         # Local jsQR image & webcam decoder
│       │   │   ├── UrlAnatomyXRay.tsx    # Structural URL spoof breakdown
│       │   │   └── CommunityLookupPanel.tsx
│       │   ├── vault/
│       │   │   ├── VaultPanel.tsx        # Local PQC check + persistent vault UI
│       │   │   └── ProofCardPanel.tsx    # .aegis.json offline signer, verifier & tamper test
│       │   ├── auth/AuthPanel.tsx        # Register / sign-in / session controls
│       │   └── architecture/ArchitectureView.tsx
│       ├── lib/crypto/                   # Canonical CBOR, ML-KEM-768, ML-DSA-65, BIP-39, FIPS vectors
│       └── services/                     # Typed clients: trust.ts, vault.ts, auth.ts
├── backend/
│   ├── migrations/                       # PostgreSQL schema migrations (001–004)
│   ├── src/
│   │   ├── app.ts                        # Express setup, CORS (extension-scoped on /trust/*), routers
│   │   ├── server.ts                     # DB-optional startup (stateless /trust/* fallback)
│   │   ├── config/env.ts                 # Zod-validated configuration
│   │   ├── routes/                       # trust.ts, auth.ts, vault-keyset.ts, vault-records.ts
│   │   ├── trust/                        # url-signals.ts, media-signals.ts, community-store.ts, engine-client.ts
│   │   ├── auth/                         # Argon2id password hashing, sessions, repository
│   │   └── vault/                        # Canonical CBOR + ML-DSA-65 verification, repositories
│   └── tests/                            # errors.test.ts, trust.test.ts, auth.test.ts, vault-*.test.ts
├── ai-engine/
│   ├── requirements.txt                  # FastAPI, Uvicorn, httpx, Pillow, NumPy
│   ├── app/
│   │   ├── main.py                       # /health, /samples, /analyze
│   │   ├── detectors.py                  # Top-5 rules, UPI parser, Unicode/jailbreak checks, calibration
│   │   ├── forensics.py                  # EXIF/text extraction & JPEG Error Level Analysis
│   │   ├── llm_enricher.py               # Optional Gemini / OpenAI summary refinement
│   │   ├── schemas.py                    # Pydantic request/response contracts
│   │   ├── samples.py                    # Minimal optional examples
│   │   └── config.py                     # Optional LLM env configuration
│   └── tests/test_analyze.py             # Unit tests for all 5 archetypes, UPI, evasion & ELA
├── extension/                            # Loadable Chrome MV3 browser extension companion
│   ├── manifest.json
│   ├── background.js                     # Right-click context menu handler
│   ├── popup.html / popup.css / popup.js
│   └── README.md
└── docs/
    ├── screenshots/                      # README screenshots
    ├── ARCHITECTURE.md
    ├── API_SPECIFICATION.md
    ├── CRYPTOGRAPHY.md
    ├── THREAT_MODEL.md
    ├── DEVELOPMENT_PLAN.md
    └── CONTRIBUTIONS.md
```

---

## Running Locally

### Prerequisites

- **Node.js** `20.19+` or `22.12+` and **npm**
- **Python** `3.9+`
- **PostgreSQL** `16+` *(optional — only needed for persistent accounts and server-stored PQC Vault records)*

### 1. Install Dependencies

```bash
npm install
python3 -m venv ai-engine/.venv
ai-engine/.venv/bin/python -m pip install -r ai-engine/requirements.txt
```

### 2. Start All Three Services

Open three terminals from the repository root:

```bash
# Terminal 1 — FastAPI AI Engine (http://127.0.0.1:8000)
cd ai-engine && .venv/bin/python -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — Trust Gateway Backend (http://127.0.0.1:3001)
npm run dev:backend

# Terminal 3 — Frontend Web App (http://127.0.0.1:5173)
npm run dev:frontend
```

Open **`http://127.0.0.1:5173`** *(use `127.0.0.1` rather than `localhost` to match the exact `FRONTEND_ORIGIN` CORS check)*.

### 3. Optional: Enable Persistent PostgreSQL Vault

```bash
cp backend/.env.example backend/.env
# Edit backend/.env and set DATABASE_URL to your PostgreSQL 16+ database
npm run migrate -w backend   # Optional; server startup also runs pending migrations
npm run dev:backend
```

### 4. Optional: Enable LLM Explanation Enrichment

Set either key before launching the AI engine (falls back cleanly to the deterministic local engine if unset or unreachable):

```bash
GEMINI_API_KEY=your_key .venv/bin/python -m uvicorn app.main:app --reload --port 8000
# or
OPENAI_API_KEY=your_key .venv/bin/python -m uvicorn app.main:app --reload --port 8000
```

---

## Environment Variables

### Backend (`backend/.env` or process environment)

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind host for Express server. |
| `PORT` | `3001` | Port for Express server. |
| `NODE_ENV` | `development` | `development`, `test`, or `production` (production enforces HTTPS `FRONTEND_ORIGIN`). |
| `FRONTEND_ORIGIN` | `http://127.0.0.1:5173` | Exact allowed web origin for CORS/CSRF checks. |
| `AI_ENGINE_URL` | `http://127.0.0.1:8000` | Base URL of the FastAPI AI engine. |
| `ENABLE_RDAP_LOOKUP` | `true` | Enables SSRF-safe RDAP domain-age lookup; set `false` for fully offline operation. |
| `DATABASE_URL` | *(optional)* | PostgreSQL connection string. When unset or unreachable, `/trust/*` stays online and `/auth`/`/vault` return `503 DATABASE_UNAVAILABLE`. |
| `TRUST_PROXY_HOPS` | `0` | Reverse proxy hop count (`0–2`). |

### Frontend (`frontend/.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `VITE_API_BASE_URL` | `http://127.0.0.1:3001` (dev) | Base URL for Trust Gateway API calls. |

### AI Engine (process environment)

| Variable | Default | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(unset)* | Optional Google Gemini API key for explanation enrichment. |
| `OPENAI_API_KEY` | *(unset)* | Optional OpenAI API key for explanation enrichment. |
| `LLM_MODEL` | `gemini-2.0-flash` / `gpt-4o-mini` | Optional model override. |
| `LLM_TIMEOUT_SECONDS` | `8` | Request timeout (`2–20` seconds). |

---

## Testing & Verification

```bash
# Type-check & build both workspaces
npm run build

# ESLint across frontend & backend
npm run lint

# Frontend cryptographic unit tests (NIST ACVP FIPS 203/204, RFC 8949, BIP-39, HKDF)
npm run test -w frontend

# Backend gateway tests (URL signals, media magic bytes/EXIF, community lookup, extension CORS)
npx tsx --test backend/tests/trust.test.ts backend/tests/errors.test.ts

# FastAPI AI engine tests (Top-5 archetypes, UPI quishing, RLO/homoglyph/jailbreak, ELA)
cd ai-engine && .venv/bin/python -m unittest discover -s tests -v
```

### PostgreSQL Integration & E2E Tests *(require disposable `*_test` DB)*

```bash
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test -w backend
TEST_DATABASE_URL=postgresql://127.0.0.1:5432/aegis_test npm run test:auth:e2e -w frontend
```

> Never point `TEST_DATABASE_URL` at a real database — integration tests migrate and truncate account tables.

---

## Current Limitations

- **No live webpage crawling:** By design, untrusted URLs are never fetched server-side, so post-click page content and JS-rendered phishing forms are not scanned.
- **Heuristic decision support:** Pattern rules and ELA highlight risk indicators — they are not legal proof or a guarantee of authenticity or maliciousness.
- **In-memory community ledger:** The SHA3-256 community store resets on backend restart until backed by persistent database storage.
- **Proof-card trust anchor:** Offline `.aegis.json` bundles use per-report `ML-DSA-65` keypairs to prove post-export immutability; linking those keys to a persistent issuer directory is planned future work.
- **Browser tests:** Playwright crypto browser tests run against Chromium and WebKit; Firefox on some macOS environments may require separate troubleshooting.

---

## Additional Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API Specification](docs/API_SPECIFICATION.md)
- [Cryptography](docs/CRYPTOGRAPHY.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Development Plan](docs/DEVELOPMENT_PLAN.md)
- [Contributions & Disclosure](docs/CONTRIBUTIONS.md)
- [Chrome Extension Guide](extension/README.md)

---

© 2026 Aegis Trust. Advisory risk signals only — always verify high-stakes requests independently.
