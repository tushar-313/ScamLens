# Development plan

The December 26–29, 2026 build window leaves little time. Prioritize a working, explainable path over feature count.

1. **Scaffold and verify** (complete): independent service starts, lint/build, documentation.
2. **Browser cryptographic foundation** (complete, isolated): key operations, AES-GCM, recovery wrapping, v1 vectors, and Chromium/WebKit checks. Firefox and deployed HTTPS behavior remain unverified.
3. **Account lifecycle** (implemented locally): PostgreSQL migrations, Argon2id registration, immediate login, sessions, and key-setup middleware. Email verification was removed by an intentional MVP scope change. Deployment validation remains open.
4. **Vault core** (in progress): backend registered-session initial key registration and atomic key/bundle storage are implemented. Signed encrypted-record backend CRUD is implemented and tested. Browser key-management and record UI integration remain; gate real data entry on a security review.
5. **Keypad experiment**: implement static and dynamic layouts with cryptographic randomness; synthetic motion generator with fixed seeds, held-out evaluation, baseline classifier, and transparent metrics. Avoid using real PINs.
6. **Optional camera guard**: explicit permission, local inference, limited detection claims, and a clear off switch. MediaPipe is deferred until this task starts.
7. **Submission**: deploy HTTPS services, record 3–5 minute demo and code walkthrough, prepare presentation, maintain build-window commits, and update contributions and AI/third-party disclosure.

If time tightens, defer the camera guard before cutting encryption correctness, signatures required by v1, authorization, or reproducible evaluation. Do not describe an unimplemented feature as functional.
