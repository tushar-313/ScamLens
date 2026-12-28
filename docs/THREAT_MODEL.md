# Threat model

## Assets and adversaries

Assets: vault plaintext, encryption keys, credentials, PIN, account session, ciphertext integrity, and experiment validity. Adversaries include a database reader, a network observer, a nearby camera/onlooker, a malicious account user, and a future cryptanalytic attacker. A compromised browser, malicious extension, or injected script is a high-impact adversary outside the initial protection guarantee.

## Surfaces and boundaries

Browser code and dependencies, authentication endpoints, ciphertext APIs, database, camera permission, and experiment inputs are attack surfaces. Browser-to-API and browser-to-AI are network boundaries. Browser-to-camera is a permission boundary. User records require server-side ownership checks even though contents are encrypted. Server-side validation, rate limits, secure sessions, and HTTPS are required before public deployment.

## Assumptions and limits

- Scrambling a keypad may weaken simple position-to-digit correlation; it does not stop screen recording, shoulder surfing, malware, or sophisticated behavioral inference. No reduction claim is valid without a fixed protocol, baselines, dataset, and measured uncertainty.
- A webcam cannot reliably identify all onlookers or secondary cameras. MediaPipe can provide local visual signals for a narrowly defined guard; false positives and misses must be measured. The camera must be opt-in, processed locally, and stoppable.
- ML-KEM addresses a class of public-key threats. It does not protect a stolen unlocked device, weak passwords, compromised JavaScript delivery, or metadata exposure.
- Browser-delivered cryptography depends on trusting the served code on every load. Calling this completely zero-knowledge would overstate the design.
- Health endpoints are implemented; the security controls here are plans, not current guarantees.
