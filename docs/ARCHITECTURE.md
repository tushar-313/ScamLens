# Architecture

## Status and dependencies

The frontend startup and two health endpoints are scaffolded. All product data flows below are planned. Frontend will call the vault API for authenticated ciphertext storage. The experiment UI may call the AI engine with synthetic or anonymized motion features. The backend does not depend on the AI engine; the AI engine must not query vault records. Both APIs should be independently deployable behind HTTPS. No database is chosen yet.

| Boundary            | Permitted data                                                                                    | Excluded data                                         |
| ------------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| Browser → vault API | Session credentials, ciphertext, nonce, authenticated metadata, public keys, wrapped key material | Plaintext vault secrets, raw private keys, actual PIN |
| Browser → AI engine | Synthetic/anonymized coordinate and timing features, experiment configuration                     | Raw video, actual PIN, vault data                     |
| Camera → browser    | Frames with explicit permission for local processing                                              | Server transmission or retention                      |

The browser is the cryptographic trust boundary. It will generate keys, encrypt/decrypt records, and hold plaintext only during use. The backend will authenticate users, authorize each record request, validate envelopes, and persist opaque ciphertext. TLS remains mandatory for credentials, metadata, and code delivery. The AI engine will calculate reproducible comparison metrics, not authenticate users or hold secrets.

## MVP sequence

1. Authenticate users and implement authorized ciphertext CRUD with a persistent store.
2. Implement and test client-side encryption and recovery before accepting real data.
3. Add a dynamic keypad and a reproducible synthetic motion experiment.
4. Add camera privacy detection only if time permits and label its actual detection scope.

Direct browser calls to separate origins need explicit CORS allowlists. Production deployment needs HTTPS, secure cookie settings, and an agreed origin layout. The health endpoints reveal only service status.
