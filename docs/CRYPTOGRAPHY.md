# Cryptography design (planned; not implemented)

## Verified primitives

NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) defines ML-KEM, including ML-KEM-768; [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) defines ML-DSA. The current [@noble/post-quantum documentation](https://www.npmjs.com/package/@noble/post-quantum) documents `ml_kem768` from `@noble/post-quantum/ml-kem.js` and `ml_dsa65` from `@noble/post-quantum/ml-dsa.js`. Verify the installed version, browser compatibility, and exact method signatures in code before use. This library has not yet been installed or integrated. Browser Web Crypto provides AES-GCM and secure random generation. SHA-3 is not available in all Web Crypto implementations; add a reviewed SHA-3 implementation only for a concrete requirement. Do not substitute SHA-256 silently where SHA-3 is required.

## Proposed key lifecycle

1. On account creation, browser generates an ML-KEM-768 keypair and a random 256-bit vault master key. A separate ML-DSA-65 keypair is generated only if signatures have a defined verification use case.
2. Encrypt each record with AES-256-GCM using a fresh 96-bit random nonce and authenticated associated data containing schema version, record ID, owner ID, and content type. Store the nonce and ciphertext together. Never reuse a nonce with the same key. Validate encoded lengths and reject malformed records.
3. ML-KEM does not directly encrypt records. To share or provision a vault key, encapsulate to a recipient public key and derive a wrapping key from the shared secret using an established KDF with context binding; wrap the vault master key with authenticated encryption. Decapsulation and unwrap occur in the browser. Key confirmation and public-key authenticity must be addressed before sharing.
4. Never persist plaintext private keys or master keys in localStorage. A password-derived wrapping key may encrypt private key material for server storage, but the KDF, parameters, password policy, brute-force resistance, and recovery process require a separate reviewed design. A PIN alone is insufficient entropy for vault key recovery.
5. Recovery must be specified and tested before real secrets are accepted. Losing the recovery secret may make data irrecoverable. Rotation must rewrap the master key or re-encrypt records as appropriate. Signatures do not replace encryption or authorization.

No cryptographic feature is complete today. In particular, no claim of post-quantum protection or zero-knowledge storage is made by this scaffold.
