# Architecture — authentication implementation and vault plan

**Implemented:** frontend startup and account view, two health endpoints, isolated browser cryptographic foundation, and PostgreSQL-backed account registration, email verification, login, sessions, logout, and lifecycle middleware. **Planned only:** key registration, vault storage, and their UI. [Cryptography](CRYPTOGRAPHY.md) is the normative byte-format definition.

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

`pending` means registered but email unverified. `verified` means the email token was consumed, but no key set exists. `key-setup-complete` is reserved for a future transaction that inserts one immutable public-key set and one encrypted private-key bundle. The current database trigger permits only `pending` → `verified` → `key-setup-complete`; no API can perform the second transition yet. Pending sessions can read `/auth/session` to see status but cannot access ordinary authenticated application routes. `requireVerified` allows verified and complete accounts; `requireKeySetupComplete` gates future vault routes. Both follow `requireSession`, which reads current account state from PostgreSQL on every request. An abandoned setup remains `verified` and must restart with newly generated recovery entropy and keys.

```mermaid
stateDiagram-v2
  [*] --> pending: Register
  pending --> verified: Confirm email token
  verified --> key_setup_complete: Planned key set + encrypted bundle transaction
  key_setup_complete --> key_setup_complete: Login, lock, unlock, logout
```

The account password is a **server authentication credential**. The 24-word BIP-39 phrase is a **browser-only vault unlock secret** encoding 32 random bytes. Password login starts a server session but does not unlock keys. The account view registers, verifies via a fragment-stripped email link, logs in, displays server state, and logs out with credentialed requests. It stores no password or session token in localStorage. The browser foundation can locally check phrases and perform cryptography, but no unlock UI or vault API integration exists. The Express API currently validates authentication input, email tokens, sessions, and lifecycle state. Future API work must validate record ownership, versions, revisions, and signatures while storing opaque ciphertext. It must never receive the phrase, raw private keys, actual PIN, or record plaintext. The AI engine has no vault database access and receives no raw video or PIN.

```mermaid
sequenceDiagram
  participant Browser
  participant API
  participant DB
  Browser->>API: Register email + password
  API->>DB: Create pending account, password verifier, email token hash
  API-->>Browser: Generic accepted response
  Browser->>API: Follow email verification link
  API->>DB: Mark verified; consume token
  Note over Browser,DB: The following key/vault integration is planned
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

The authentication module now uses PostgreSQL via `pg` and checksum-checked SQL migration `001_auth.sql`. A managed PostgreSQL instance remains the deployment recommendation. Backend startup applies migrations under an advisory lock before listening. Keep database and SMTP credentials on the backend. The current API allows one exact frontend origin with credentialed CORS and requires that Origin for mutations; production cookies are `Secure`, `HttpOnly`, `SameSite=Lax`, host-only, and prefixed `__Host-`. Development uses a non-Secure loopback cookie and a private local mail outbox. Rate limits use process memory, so multiple API replicas need a shared limiter before deployment. Email verification demonstrates address control at verification time; it does not authenticate a cryptographic public key.

| Entity                                    | Minimum fields / relationship                                                                                                         | Constraints and sensitivity                                                                                             |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `users` (implemented)                     | `id` UUID PK, `email_normalized`, `password_hash`, `state` constrained text (`pending`, `verified`, `key-setup-complete`), timestamps | Unique normalized email; Argon2id verifier sensitive; transition trigger; no phrase                                     |
| `email_verification_tokens` (implemented) | `id` UUID PK, `user_id` FK, `token_hash` `bytea`, `expires_at`, `consumed_at`, `created_at`                                           | 32-byte SHA-256 hash of a random token; one unconsumed token per user; no raw token in DB                               |
| `sessions` (implemented)                  | `id` UUID PK, `user_id` FK, `token_hash` `bytea`, `expires_at`, `revoked_at`, `created_at`                                            | 32-byte SHA-256 hash of a random cookie token; expiry and revocation checked from DB                                    |
| `public_keys`                             | `id` (client key-set UUID) PK, `user_id` FK, `kem_public_key`, `dsa_public_key`, `fingerprint_sha3_256`, `created_at`                 | Exactly one immutable key set per user in MVP; validate algorithm/length/fingerprint; public but substitution-sensitive |
| `private_key_envelopes`                   | `user_id` PK/FK, `key_set_id` FK, `schema_version`, `salt`, `nonce`, `ciphertext_and_tag`, `updated_at`                               | Exactly one per key set; AES-GCM-wrapped raw keys; no server decrypt path                                               |
| `vault_records`                           | `id` (client UUID) PK, `user_id` FK, `key_set_id` FK, `revision`, v1 envelope fields, timestamps                                      | Index `(user_id,id)`; bounded binary lengths; title/type encrypted; signed deterministic CBOR fields                    |
| Cryptographic metadata                    | `schema_version`, algorithm IDs, fingerprint, nonce/salt lengths in key and record rows                                               | No separate table in MVP; version 1 fixes algorithms; unknown version rejected                                          |

Binary fields are PostgreSQL `bytea` and unpadded base64url in transport JSON. `ON DELETE CASCADE` applies to account-owned rows. Server timestamps, record counts, ciphertext sizes, and access timing still leak information. ML-DSA signatures and AES-GCM do not prevent server deletion or replay of older valid records. Password reset and private-key rotation are outside MVP; password reset cannot restore vault keys.

The browser foundation now uses pinned noble/scure packages and `@levischuck/tiny-cbor` for the v1 fixed-array subset. Fingerprint export is planned as an offline printable/downloadable card; new-device comparison is a UI step after local phrase unlock. Neither UI nor server key-registration flow exists yet.
