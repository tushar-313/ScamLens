# Development plan

The December 26–29, 2026 build window leaves little time. Prioritize a working, explainable path over feature count.

1. **Scaffold and verify** (current): independent service starts, lint/build, documentation.
2. **Vault core**: choose persistence, implement registration/session handling, authorization, validation, and encrypted-record CRUD. Add focused tests for ownership and malformed envelopes.
3. **Browser cryptography**: inspect installed library API, implement key creation, AES-GCM record encryption, safe key wrapping/recovery design, and round-trip/tamper tests. Gate real data entry on this.
4. **Keypad experiment**: implement static and dynamic layouts with cryptographic randomness; synthetic motion generator with fixed seeds, held-out evaluation, baseline classifier, and transparent metrics. Avoid using real PINs.
5. **Optional camera guard**: explicit permission, local inference, limited detection claims, and a clear off switch. MediaPipe is deferred until this task starts.
6. **Submission**: deploy HTTPS services, record 3–5 minute demo and code walkthrough, prepare presentation, maintain build-window commits, and update contributions and AI/third-party disclosure.

If time tightens, cut the camera guard and signatures before cutting encryption correctness, authorization, or reproducible evaluation. Do not describe an unimplemented feature as functional.
