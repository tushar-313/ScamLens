# Architecture — account authentication and planned vault

**Implemented:** React account view, Express account/session API, PostgreSQL migrations, AI and backend health endpoints, and isolated browser cryptographic foundation. **Planned:** key registration, encrypted vault records, keypad experiment, and camera guard. [Cryptography](CRYPTOGRAPHY.md) defines the v1 byte format.

```mermaid
flowchart LR
  U[User: account password and later BIP-39 phrase] --> B[Browser: account UI and isolated cryptography]
  B -->|HTTPS: credentials and session cookie| V[Express API]
  V --> P[(PostgreSQL)]
  B -->|Planned: public keys and ciphertext| V
  B -->|Planned: synthetic motion features| A[FastAPI experiment engine]
```

## Account states and trust boundaries

Registration creates `registered`; there is no email verification. A future atomic transaction that stores one public-key set and encrypted private-key bundle may transition the account to `key-setup-complete`. Migration `002_remove_email_verification.sql` maps existing `pending` and `verified` accounts to `registered`, retains existing `key-setup-complete` accounts and sessions, removes the verification-token table, and replaces the state constraint and trigger. Migration `001_auth.sql` remains unchanged for history. No current API changes state after registration.

```mermaid
stateDiagram-v2
  [*] --> registered: Register
  registered --> key_setup_complete: Planned atomic key registration
  key_setup_complete --> key_setup_complete: Login, lock, unlock, logout
```

The account password authenticates to the server. The planned 24-word BIP-39 phrase unlocks encrypted keys **only in the browser**. Login creates a database-backed session but does not unlock vault keys. `requireSession` checks the hashed cookie token, expiry, revocation, and current account state on every request. Future key registration will require a registered session; every vault route must also apply `requireKeySetupComplete`. Client requests cannot set lifecycle state. The API must never receive the phrase, private keys, plaintext vault records, actual PIN, or camera footage. The AI engine has no database access.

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
  Note over Browser,DB: Key setup and vault requests are planned
  Browser->>Browser: Generate keys and phrase; wrap keys locally
  Browser->>API: Register public keys + encrypted bundle
  API->>DB: Atomically store bundle and mark key-setup-complete
```

## Persistence and deployment

PostgreSQL stores `users` (`id` UUID, normalized unique email, Argon2id `password_hash`, constrained state, timestamps) and `sessions` (UUID, user FK, 32-byte SHA-256 token hash, expiry, revocation, timestamps). Migration history is checksum checked and applied under an advisory lock. No email-verification token or SMTP table exists after migration 002. `ON DELETE CASCADE` applies to account-owned sessions. Expired sessions need a future pruning job.

Planned tables are `public_keys`, `private_key_envelopes`, and `vault_records` as described in [API specification](API_SPECIFICATION.md). Their creation and the `registered` → `key-setup-complete` transaction are outside this change. Public-key authenticity, ciphertext metadata exposure, and rollback/deletion limitations remain as documented in [threat model](THREAT_MODEL.md).

The API allows one exact frontend origin with credentialed CORS and requires it for mutations. Production cookies are host-only `__Host-aegis_session` with `Secure`, `HttpOnly`, and `SameSite=Lax`; loopback development uses a non-Secure cookie. TLS termination, HSTS, proxy trust, database TLS, and a shared rate limiter still need deployment validation. Rate limits currently use process memory. The browser stores no password or session token in localStorage.
