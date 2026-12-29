# Architecture — account authentication and initial vault key management

**Implemented:** React account view, Express account/session API, PostgreSQL account/session/key-set/record migrations, `POST` and `GET /vault/keyset`, encrypted record CRUD, AI and backend health endpoints, and isolated browser cryptographic foundation. **Planned:** key-management UI, keypad experiment, and camera guard. [Cryptography](CRYPTOGRAPHY.md) defines the v1 byte format.

```mermaid
flowchart LR
  U[User: account password and later BIP-39 phrase] --> B[Browser: account UI and isolated cryptography]
  B -->|HTTPS: credentials and session cookie| V[Express API]
  V --> P[(PostgreSQL)]
  B -->|Initial key set: public keys and opaque encrypted bundle| V
  B -->|Signed canonical CBOR encrypted records| V
  B -->|Planned: synthetic motion features| A[FastAPI experiment engine]
```

## Account states and trust boundaries

Registration creates `registered`; there is no email verification. `POST /vault/keyset` atomically stores one public-key set and encrypted private-key bundle and transitions the account to `key-setup-complete`. Migration `002_remove_email_verification.sql` maps existing `pending` and `verified` accounts to `registered`, retains existing `key-setup-complete` accounts and sessions, removes the verification-token table, and replaces the state constraint and trigger. Migration `003_vault_keysets.sql` adds the initial key-set table without changing migration history.

```mermaid
stateDiagram-v2
  [*] --> registered: Register
  registered --> key_setup_complete: Atomic initial key registration
  key_setup_complete --> key_setup_complete: Login, lock, unlock, logout
```

The account password authenticates to the server. The 24-word BIP-39 phrase unlocks encrypted keys **only in the browser**; no key-management UI is integrated yet. Login creates a database-backed session but does not unlock vault keys. `requireSession` checks the hashed cookie token, expiry, revocation, and current account state on every request. Initial registration requires a session and locks the user row to check `registered` inside the transaction. `GET /vault/keyset` and all record routes require `requireKeySetupComplete`; record routes also require an existing key-set row. Client requests cannot directly set lifecycle state. The API must never receive the phrase, entropy, plaintext private keys, decrypted bundles, plaintext vault records, actual PIN, or camera footage. The AI engine has no database access.

```mermaid
sequenceDiagram
  participant Browser
  participant API
  participant DB
  Browser->>API: Register email + password
  API->>DB: Store registered account and Argon2id verifier
  API-->>Browser: Generic accepted response
  Browser->>API: Login email + password
  API->>DB: Verify password; store hashed session token
  API-->>Browser: HttpOnly session cookie and registered state
  Browser->>API: GET /auth/session
  API->>DB: Check session expiry, revocation, current state
  Note over Browser,DB: Browser key-management and record UI remain planned
  Browser->>Browser: Generate keys and phrase; wrap keys locally
  Browser->>API: POST /vault/keyset with public keys + encrypted bundle
  API->>API: Validate lengths and canonical base64url; recompute SHA3-256 fingerprint
  API->>DB: Lock user; insert key set and mark key-setup-complete in one transaction
  Browser->>API: GET /vault/keyset with session
  API->>DB: Check current state; read public keys and ciphertext
  API-->>Browser: Public keys and opaque recovery envelope
```

## Persistence and deployment

PostgreSQL stores `users` (`id` UUID, normalized unique email, Argon2id `password_hash`, constrained state, timestamps), `sessions` (UUID, user FK, 32-byte SHA-256 token hash, expiry, revocation, timestamps), and `vault_keysets` (one user-owned row with fixed-length public keys, fingerprint, and encrypted recovery envelope). Key-set rows are immutable through the current API. Migration history is checksum checked and applied under an advisory lock. No email-verification token or SMTP table exists after migration 002. `ON DELETE CASCADE` applies to account-owned sessions and key sets. Expired sessions need a future pruning job.

The initial key set is one `vault_keysets` row rather than separate public-key and recovery-envelope tables. Migration 004 stores each user-owned record ID, revision, exact signed CBOR envelope bytes, and timestamps in `vault_records`; it stores no title or plaintext. Record writes verify ML-DSA-65, owner/key-set binding, and revision progression. Updates and deletes use atomic revision compare-and-swap. The backend computes the fingerprint from deterministic CBOR of the two public keys but cannot prove that the opaque recovery ciphertext decrypts to the corresponding private keys. Historical accounts already marked `key-setup-complete` without a key-set row receive `409 KEYSET_UNAVAILABLE` on GET; they are not downgraded or given fabricated keys. Their remediation remains an operational decision. Public-key authenticity, ciphertext metadata exposure, and rollback/deletion limitations remain as documented in [threat model](THREAT_MODEL.md).

The API allows one exact frontend origin with credentialed CORS and requires it for mutations. The key-set POST route has a 32 KiB JSON limit; record POST/PUT have 40 KiB for base64url-expanded CBOR. Other routes retain 8 KiB, and decoded fields have stricter byte limits. Both key-set routes return `Cache-Control: no-store`. Production cookies are host-only `__Host-aegis_session` with `Secure`, `HttpOnly`, and `SameSite=Lax`; loopback development uses a non-Secure cookie. TLS termination, HSTS, proxy trust, database TLS, and a shared rate limiter still need deployment validation. Rate limits currently use process memory. The browser stores no password or session token in localStorage.
