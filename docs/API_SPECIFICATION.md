# API specification — authentication and initial vault key management

**Implemented:** backend and AI `GET /health`; account endpoints; `POST /vault/keyset` and `GET /vault/keyset`; encrypted record CRUD; PostgreSQL accounts, sessions, key sets, and records; browser account view. **Planned:** key-management UI and recovery-envelope rotation. The browser cryptographic foundation remains isolated from the API. [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) defines the v1 bytes.

## Authentication transport and enforcement

The API accepts JSON with an 8 KiB body limit except `POST /vault/keyset`, which has a route-scoped 32 KiB limit for base64url-expanded data. Request objects reject unknown fields. Errors use `{ "error": { "code": "...", "message": "..." } }` and never echo passwords or cookies. Unsafe methods require JSON and an exact configured `Origin`; credentialed CORS allows only that origin. Production must provide HTTPS. Login sets an opaque 32-byte random token encoded as canonical unpadded base64url in a `Secure; HttpOnly; SameSite=Lax; Path=/` `__Host-aegis_session` cookie. Loopback development uses a non-Secure `aegis_session` cookie. Only SHA-256 session-token hashes are stored. Sessions last 24 hours and are checked against PostgreSQL for expiry, revocation, and current account state on every request. Registration and login have per-IP limits of 5 and 10 attempts per 15 minutes; the current limiter is process-local.

Registration creates a `registered` account immediately. No email ownership check or verification token exists. The only permitted lifecycle transition is `registered` → `key-setup-complete`, performed atomically with initial key-set insertion. `requireSession` permits ordinary authenticated routes; `requireKeySetupComplete` gates key-set retrieval and every record route; record routes also require an existing key-set row. Login authenticates the account password and **never** unlocks vault keys. No client endpoint can directly change account state.

## Implemented account endpoints

| Method / path         | Request               | Success response                   | Behavior                                                                                                                                                                                                                            |
| --------------------- | --------------------- | ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /auth/register` | `{ email, password }` | `202 { status: "accepted" }`       | Trim and lowercase syntactically valid email (max 254 characters); require 12–128 character password; store Argon2id verifier. A duplicate gets the same response without a second account. The new account can immediately log in. |
| `POST /auth/login`    | `{ email, password }` | `200 { userId, state: "registered" | "key-setup-complete", expiresAt }` and session cookie                                                                                                                                                                               | The same `401` body covers unknown email and wrong password. Password length is bounded at 128 characters. |
| `GET /auth/session`   | none                  | `200 { userId, state, expiresAt }` | Requires a live, unrevoked database session; does not assert vault-unlock status.                                                                                                                                                   |
| `POST /auth/logout`   | `{}`                  | `204` and cleared cookie           | Idempotently revokes the server session. The browser clears its local account view; future vault UI must also clear unlocked keys.                                                                                                  |

Removed routes `POST /auth/verify-email` and `POST /auth/verification-resend` return `404 NOT_FOUND`. Registration keeps the generic `202` response to reduce email enumeration through response content; timing differences may remain. Password verifiers use Argon2id with a per-hash random salt and `m=19456` KiB, `t=2`, `p=1`, matching an [OWASP minimum configuration](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Hash cost and concurrent login capacity need measurement before deployment. Password reset remains outside MVP and could not recover cryptographic keys.

Authentication errors include `400 INVALID_REQUEST`, `401 INVALID_CREDENTIALS` or `UNAUTHENTICATED`, `403 ORIGIN_REQUIRED` or `ORIGIN_DENIED`, `404 NOT_FOUND`, `413 PAYLOAD_TOO_LARGE`, `415 JSON_REQUIRED`, and `429 RATE_LIMITED`; unexpected errors return generic `500 INTERNAL_ERROR`. Future vault routes use `403 KEY_SETUP_REQUIRED` until the account has completed key setup. The browser uses `credentials: "include"` and stores no password or session token in localStorage. Production requires a correctly configured trusted reverse proxy if `TRUST_PROXY_HOPS` is nonzero; a shared rate-limit store is needed for multiple API replicas.

## Implemented initial key-set endpoints

`POST /vault/keyset` requires an active session and JSON with exactly these fields:

```json
{
  "schemaVersion": 1,
  "keySetId": "canonical-lowercase-uuid",
  "kemPublicKey": "base64url",
  "dsaPublicKey": "base64url",
  "fingerprintSha3_256": "base64url",
  "recoveryEnvelope": {
    "schemaVersion": 1,
    "keySetId": "canonical-lowercase-uuid",
    "fingerprintSha3_256": "base64url",
    "salt": "base64url",
    "nonce": "base64url",
    "ciphertextAndTag": "base64url"
  }
}
```

Every binary value is canonical **unpadded** base64url. `keySetId` is lowercase canonical UUID text, and both copies must match exactly. `schemaVersion` must be 1 in both places. The backend decodes exact 1,184-byte ML-KEM and 1,952-byte ML-DSA public keys, exact 32-byte fingerprint and salt, exact 12-byte nonce, and 16–12,288-byte recovery ciphertext including its GCM tag. It recomputes `SHA3-256(CBOR(["AV-keyset-v1", kemPublicKey, dsaPublicKey]))` and requires both fingerprint fields to match. It never accepts `userId` in the body; ownership comes from the session. On success it inserts one immutable initial key-set row and transitions `registered` → `key-setup-complete` in one transaction, returning `201 { keySetId, fingerprintSha3_256, state: "key-setup-complete" }`. A repeat or concurrent registration returns `409 KEY_SETUP_CONFLICT` without replacing the row.

`GET /vault/keyset` requires a `key-setup-complete` session and returns `200` with the complete POST object plus `createdAt` (ISO UTC text). Both routes send `Cache-Control: no-store`. A registered account receives `403 KEY_SETUP_REQUIRED` on GET. A historical `key-setup-complete` account with no row receives `409 KEYSET_UNAVAILABLE`; the API neither downgrades that account nor invents keys. POST also returns `409 KEY_SETUP_CONFLICT` for that state. Operational remediation for such accounts is a separate decision.

Key-set errors use the shared error shape: malformed/unsupported/inconsistent fields `400 INVALID_REQUEST`, missing/expired session `401 UNAUTHENTICATED`, duplicate/state conflict `409 KEY_SETUP_CONFLICT`, oversized JSON `413 PAYLOAD_TOO_LARGE`, and wrong content type `415 JSON_REQUIRED`. The backend treats `ciphertextAndTag` as opaque: fingerprint checks do not prove that it decrypts to a valid matching private bundle. Browser unlock must authenticate and validate it locally.

The server never receives the BIP-39 phrase or its original 32 entropy bytes. Phrase confirmation happens locally before `POST /vault/keyset`. If setup stops before the POST succeeds, the account remains `registered` and the browser should generate new entropy and keys when retrying. There is no server-side phrase recovery endpoint.

## Planned recovery-envelope rotation

`PUT /vault/keyset/recovery-envelope` is **not implemented**. A future design must verify the signature over deterministic CBOR of `["AV-phrase-rotate-v1", 1, userIdBytes, keySetIdBytes, fingerprintBytes, expectedUpdatedAt, newSalt, newNonce, newCiphertextAndTag]` and use compare-and-swap. No rotation request is accepted by the current API.

## Record envelope and routes

The v1 record header is the deterministic CBOR array `H = [1, userId:bstr16, recordId:bstr16, revision:uint>=1, keySetId:bstr16, fingerprint:bstr32]`. AAD is `CBOR(["AV-record-aad-v1", H])`. The signed core is `R = [H, kemCiphertext:bstr, kdfSalt:bstr32, nonce:bstr12, ciphertextAndTag:bstr]`. The signature input is **exactly** `CBOR(["AV-record-sign-v1", R])`; the envelope is `E = [R, signature:bstr]`. Both signer and verifier use the same deterministic encoding profile and exact schema. Algorithms are fixed by version 1: ML-KEM-768, HKDF-SHA-256, AES-256-GCM with 16-byte tag, ML-DSA-65, and SHA3-256 fingerprint. Unknown versions are rejected rather than guessed. The encrypted payload holds title, type, and secret; none are public API fields.

The API transports the **exact canonical CBOR envelope bytes** as an unpadded base64url string; it does not accept a JSON reconstruction of the envelope. `POST` and `PUT` have a route-scoped 40 KiB JSON limit. The decoded envelope is limited to 24 KiB, and its ciphertext-plus-tag to 16,400 bytes. Requests reject unknown JSON fields. All routes require a live session, `key-setup-complete`, and a real key-set row; user ID comes only from the session. Every response sends `Cache-Control: no-store`.

| Method / path                     | Request                                            | Success response                                                               | Enforcement                                                                                 |
| --------------------------------- | -------------------------------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| `POST /vault/records`             | `{ envelope: "base64url-cbor" }`                   | `201 { recordId, revision: 1 }`                                                | Signed v1 envelope, bound user/key set/fingerprint, initial revision 1, unique record ID.   |
| `GET /vault/records`              | none                                               | `200 { records: [{ recordId, revision, createdAt, updatedAt }] }`              | Lists only the authenticated user's metadata; no envelopes.                                 |
| `GET /vault/records/:recordId`    | none                                               | `200 { recordId, revision, createdAt, updatedAt, envelope: "base64url-cbor" }` | Owner-scoped lookup; revalidates stored envelope and signature.                             |
| `PUT /vault/records/:recordId`    | `{ envelope: "base64url-cbor", expectedRevision }` | `200 { recordId, revision }`                                                   | Envelope ID must match path; signed revision must be expected + 1; atomic compare-and-swap. |
| `DELETE /vault/records/:recordId` | `{ expectedRevision }`                             | `204`                                                                          | Owner-scoped delete at the expected revision; stale revision returns `409`.                 |

`recordId` is lowercase canonical UUID text in paths/responses and the same 16 bytes as the signed CBOR header. `POST` and `PUT` verify ML-DSA-65 against the registered public key over `CBOR(["AV-record-sign-v1", R])`; the backend never decrypts. `GET` rejects corrupt or mismatched stored envelopes with `409 RECORD_UNAVAILABLE` rather than returning them. DELETE uses an 8 KiB JSON parser. Browser code must still verify signatures and GCM tags when opening records.

Use `400` malformed, `401` no session, `403` CSRF/state violation, `404` absent or unowned record, `409` duplicate/stale revision, and `413` oversized. The server checks ML-DSA against its registered key as an early reject; the browser verifies again against the key authenticated by its decrypted bundle. A server-provided fingerprint alone is not an authenticity proof. Signature and revision checks do not prevent a malicious server from withholding or replaying older valid data.

The separate AI service may later add `POST /experiments/simulate` for seeded synthetic/anonymized motion features. It must reject raw video, images, and actual PINs and has no vault access.

Fingerprint-card export is browser-local and has no API endpoint. The card contains public key-set UUID, version/algorithm label, and full SHA3-256 fingerprint only. A new device compares it against a locally recomputed value after phrase unlock; a server-provided fingerprint cannot serve as the reference.

For v1, record plaintext is limited to 16 KiB, `ciphertextAndTag` to 16,400 bytes, the encoded record envelope to 24 KiB before CBOR decoding, and the recovery `ciphertextAndTag` to 12 KiB. The implemented POST/PUT 40 KiB JSON limit accounts for base64url expansion while decoded-byte limits remain enforced. `expectedUpdatedAt` in rotation is canonical UTC `YYYY-MM-DDTHH:mm:ss.sssZ` text.
