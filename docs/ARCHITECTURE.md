# Architecture — revised Phase 2 proposal

**Implemented:** frontend startup, two health endpoints, and isolated browser cryptographic foundation. **Proposed only:** all account, vault, and database flows below. [Cryptography](CRYPTOGRAPHY.md) is the normative byte-format definition.

```mermaid
flowchart LR
  U[User: account password and BIP-39 phrase] --> B[Browser: key generation, unlock, encrypt, sign]
  B -->|HTTPS: credentials, public keys, ciphertext| V[Express API]
  V --> P[(Managed PostgreSQL)]
  V --> M[Email verification delivery]
  B -->|Synthetic/anonymized motion features only| A[FastAPI experiment engine]
  C[Optional camera] -->|Local processing after permission| B
```

## States and trust boundaries

`pending` means registered but email unverified. `verified` means the email token was consumed, but no key set exists. `key-setup-complete` means the verified account has one immutable public-key set and one encrypted private-key bundle, inserted together. Only `verified` may register keys; only `key-setup-complete` may use vault-record routes. All transitions occur server-side in database transactions; a session does not bypass state checks. An abandoned setup remains `verified` and must restart with newly generated recovery entropy and keys.

```mermaid
stateDiagram-v2
  [*] --> pending: Register
  pending --> verified: Confirm email token
  verified --> key_setup_complete: Register key set + encrypted bundle
  key_setup_complete --> key_setup_complete: Login, lock, unlock, logout
```

The account password is a **server authentication credential**. The 24-word BIP-39 phrase is a **browser-only vault unlock secret** encoding 32 random bytes. Password login starts a server session but does not unlock keys. The browser locally checks the recovery phrase and private-key bundle, handles plaintext and raw keys in tab memory, and signs/encrypts records. The Express API validates requests, email tokens, sessions, ownership, versions, revisions, and signatures, and stores opaque ciphertext. It never receives the phrase, raw private keys, actual PIN, or record plaintext. The AI engine has no vault database access and receives no raw video or PIN.

```mermaid
sequenceDiagram
  participant Browser
  participant API
  participant DB
  Browser->>API: Register email + password
  API->>DB: Create pending account, password verifier, email token hash
  API-->>Browser: Pending status
  Browser->>API: Follow email verification link
  API->>DB: Mark verified; consume token
  Browser->>Browser: Generate keys + 24 words; confirm phrase; wrap private keys
  Browser->>API: Register public keys + encrypted bundle
  API->>DB: Atomically store key set/bundle; mark key-setup-complete
  Browser->>Browser: Display locally calculated fingerprint
  Browser->>Browser: ML-KEM encapsulate; HKDF; AES-GCM; ML-DSA sign
  Browser->>API: Store signed encrypted record
  API->>DB: Check session, state, owner, revision, signature
  Browser->>API: Retrieve owned envelope
  API-->>Browser: Ciphertext, KEM ciphertext, nonce, salt, signature
  Browser->>Browser: Verify, decapsulate, derive, decrypt
```

## Persistence and deployment

Recommend **managed PostgreSQL** for a durable hackathon deployment. Use SQL migrations and a small Node driver. SQLite is suitable only with a single server instance and durable volume. Keep database and email-provider credentials on the backend. Prefer same-site HTTPS for browser/API; otherwise configure exact credentialed CORS origins. Use Secure, HttpOnly, SameSite cookies, CSRF protection, strict Origin checks, short-lived email tokens, rate limits, and minimal logs. Email verification demonstrates address control at verification time; it does not authenticate a cryptographic public key.

| Entity                      | Minimum fields / relationship                                                                                             | Constraints and sensitivity                                                                                             |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `users`                     | `id` UUID PK, `email_normalized`, `password_hash`, `state` enum (`pending`, `verified`, `key-setup-complete`), timestamps | Unique email; Argon2id verifier sensitive; state transition enforced; no phrase                                         |
| `email_verification_tokens` | `id` UUID PK, `user_id` FK, `token_hash`, `expires_at`, `consumed_at`                                                     | Random one-time token; hash at rest; short expiry; rate-limit resend; no token in logs                                  |
| `sessions`                  | `id` UUID PK, `user_id` FK, `token_hash`, `expires_at`, `revoked_at`, `created_at`                                        | Unique token hash; no raw cookie token in DB                                                                            |
| `public_keys`               | `id` (client key-set UUID) PK, `user_id` FK, `kem_public_key`, `dsa_public_key`, `fingerprint_sha3_256`, `created_at`     | Exactly one immutable key set per user in MVP; validate algorithm/length/fingerprint; public but substitution-sensitive |
| `private_key_envelopes`     | `user_id` PK/FK, `key_set_id` FK, `schema_version`, `salt`, `nonce`, `ciphertext_and_tag`, `updated_at`                   | Exactly one per key set; AES-GCM-wrapped raw keys; no server decrypt path                                               |
| `vault_records`             | `id` (client UUID) PK, `user_id` FK, `key_set_id` FK, `revision`, v1 envelope fields, timestamps                          | Index `(user_id,id)`; bounded binary lengths; title/type encrypted; signed deterministic CBOR fields                    |
| Cryptographic metadata      | `schema_version`, algorithm IDs, fingerprint, nonce/salt lengths in key and record rows                                   | No separate table in MVP; version 1 fixes algorithms; unknown version rejected                                          |

Binary fields are PostgreSQL `bytea` and unpadded base64url in transport JSON. `ON DELETE CASCADE` applies to account-owned rows. Server timestamps, record counts, ciphertext sizes, and access timing still leak information. ML-DSA signatures and AES-GCM do not prevent server deletion or replay of older valid records. Password reset and private-key rotation are outside MVP; password reset cannot restore vault keys.

The browser foundation now uses pinned noble/scure packages and `@levischuck/tiny-cbor` for the v1 fixed-array subset. Fingerprint export is planned as an offline printable/downloadable card; new-device comparison is a UI step after local phrase unlock. Neither UI nor server key-registration flow exists yet.
