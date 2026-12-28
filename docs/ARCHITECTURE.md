# Architecture — proposed Phase 2 design

**Implemented:** three service startups and two health endpoints. **Proposed:** every flow below. No vault storage or crypto is implemented.

```mermaid
flowchart LR
    U[User: password and recovery phrase] --> B[Browser: React, keys, encryption, verification]
    B -->|HTTPS: authentication, public keys, encrypted bundles and records| V[Express vault API]
    V --> P[(Managed PostgreSQL)]
    B -->|Synthetic/anonymized motion features only| A[FastAPI experiment engine]
    C[Optional camera] -->|Explicit permission, local processing| B
```

## Trust boundaries and service dependencies

The browser is the cryptographic endpoint. It generates the recovery phrase, ML-KEM and ML-DSA keypairs; it encrypts, signs, verifies, decapsulates, and decrypts. It keeps plaintext and raw private keys in tab memory only while unlocked. The Express API handles password authentication, cookie sessions, request validation, record ownership, revision checks, and opaque storage. It must never receive the phrase, raw private keys, raw PIN, or plaintext records. The AI engine is independent of vault storage and accepts only synthetic or anonymized experiment features; it never gets raw footage or actual PINs.

The account password is a **server authentication credential**. The recovery phrase is a **client-only cryptographic unlock secret**. A valid server session does not imply vault unlock. ML-KEM is used per record to establish an AES key; ML-DSA signs each record envelope; SHA3-256 fingerprints public keys. [Crypto details](CRYPTOGRAPHY.md) define the workflow.

```mermaid
sequenceDiagram
    participant Browser
    participant API
    participant DB
    Browser->>Browser: Generate keys and recovery phrase; encrypt private-key bundle
    Browser->>API: Register password and encrypted key material
    API->>DB: Store password verifier, public keys, encrypted bundle
    Browser->>Browser: Encapsulate, derive AES key, encrypt and sign record
    Browser->>API: Upload opaque signed envelope with session cookie
    API->>DB: Authorize and store envelope
    Browser->>API: Retrieve owned envelope
    API-->>Browser: Ciphertext, KEM ciphertext, nonce, salt, signature
    Browser->>Browser: Verify, decapsulate, derive, decrypt
```

## Persistence and deployment

Recommend **managed PostgreSQL** for the deployed MVP: one durable database shared by deployments, transactions for registration and revision updates, and simple SQL constraints. Use a small migration set and a Node PostgreSQL driver; avoid a large ORM. SQLite is reasonable only for a single instance with a durable volume, which common hackathon hosting may not provide. PostgreSQL credentials stay on the backend. Browser and API should be same-site behind HTTPS if possible; otherwise configure exact CORS origins and credential handling. Set Secure, HttpOnly, SameSite session cookies and CSRF protection. Do not serve the vault from untrusted third-party scripts.

## Minimum database model

| Entity                  | Fields and relationships                                                                                                                                                | Constraints and sensitive data                                                                                                     |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `users`                 | `id` UUID PK, `email_normalized`, `password_hash`, `created_at`, `disabled_at`                                                                                          | Unique normalized email; Argon2id verifier is sensitive; never store recovery phrase                                               |
| `sessions`              | `id` UUID PK, `user_id` FK, `token_hash`, `created_at`, `expires_at`, `revoked_at`                                                                                      | Unique token hash; cookie contains random token; delete expired rows; store no plaintext token                                     |
| `public_keys`           | `id` UUID PK, `user_id` FK, `kem_algorithm`, `kem_public_key`, `dsa_algorithm`, `dsa_public_key`, `fingerprint_sha3_256`, `created_at`                                  | One active set per user in MVP; validate exact lengths/algorithms; immutable after registration; public but substitution-sensitive |
| `private_key_envelopes` | `user_id` PK/FK, `key_set_id` FK, `schema_version`, `kdf_salt`, `nonce`, `ciphertext`, `updated_at`                                                                     | One per user; ciphertext includes both raw private keys and their public keys; no server decrypt path; length limits               |
| `vault_records`         | `id` UUID PK, `user_id` FK, `key_set_id` FK, `revision`, `kem_ciphertext`, `kdf_salt`, `nonce`, `ciphertext`, `signature`, `schema_version`, `created_at`, `updated_at` | Composite ownership lookup `(user_id,id)`; unique ID; revision > 0; cap payload size; title and type encrypted                     |
| `crypto_metadata`       | No separate table for MVP                                                                                                                                               | Version, algorithms, fingerprint, and AAD fields belong in key and record rows; avoid redundant state                              |

Use `ON DELETE CASCADE` for account-owned rows. Store binary fields as `bytea` and encode as base64url at the JSON boundary. Timestamps and counts leak usage patterns. Revisions prevent accidental overwrites; they do not defeat a malicious database rollback.
