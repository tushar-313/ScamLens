"""Independent one-time v1 fixture generator; run with cryptography 50.0.0 and cbor2 5.7.1.

This script is test tooling, not application code. Random KEM encapsulation, salt,
nonce, and ML-DSA signing make a fresh valid fixture on each run.
"""
import hashlib
import json
import os
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).parent
kem = json.loads((ROOT / "ML-KEM-keyGen-FIPS203.json").read_text())
dsa = json.loads((ROOT / "ML-DSA-keyGen-FIPS204.json").read_text())
kem_private = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(kem["d"] + kem["z"]))
dsa_private = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(dsa["seed"]))
kem_public = kem_private.public_key().public_bytes_raw()
dsa_public = dsa_private.public_key().public_bytes_raw()
assert kem_public.hex().upper() == kem["ek"]
assert dsa_public.hex().upper() == dsa["pk"]

cbor = lambda value: cbor2.dumps(value, canonical=True)
fingerprint = hashlib.sha3_256(cbor(["AV-keyset-v1", kem_public, dsa_public])).digest()
user_id = bytes.fromhex("00112233445566778899aabbccddeeff")
record_id = bytes.fromhex("102132435465768798a9babbdcddedef")
key_set_id = bytes.fromhex("ffeeddccbbaa99887766554433221100")
header = [1, user_id, record_id, 1, key_set_id, fingerprint]
shared_secret, kem_ciphertext = kem_private.public_key().encapsulate()
assert kem_private.decapsulate(kem_ciphertext) == shared_secret
salt = os.urandom(32)
nonce = os.urandom(12)
info = cbor(["AV-record-key-v1", header])
aad = cbor(["AV-record-aad-v1", header])
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared_secret)
plaintext = b"AEGIS v1 cross-implementation fixture"
ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
core = [header, kem_ciphertext, salt, nonce, ciphertext_and_tag]
signature_input = cbor(["AV-record-sign-v1", core])
signature = dsa_private.sign(signature_input)
dsa_private.public_key().verify(signature, signature_input)
envelope = cbor([core, signature])
fixture = {
    "provenance": "Generated independently with Python cryptography 50.0.0 (OpenSSL 4.1.0) and cbor2 5.7.1; key seeds from pinned NIST ACVP keyGen cases; test-only random encapsulation/salt/nonce/signature",
    "sourceRevision": "3adf0837732eab0f801b387692b2db2166687208",
    "userIdHex": user_id.hex(),
    "recordIdHex": record_id.hex(),
    "keySetIdHex": key_set_id.hex(),
    "fingerprintHex": fingerprint.hex(),
    "kemPublicKeyHex": kem_public.hex(),
    "kemSecretKeyHex": kem["dk"].lower(),
    "dsaPublicKeyHex": dsa_public.hex(),
    "dsaSecretKeyHex": dsa["sk"].lower(),
    "plaintextHex": plaintext.hex(),
    "recordInfoHex": info.hex(),
    "recordAadHex": aad.hex(),
    "signatureInputHex": signature_input.hex(),
    "envelopeHex": envelope.hex(),
}
(ROOT / "v1-independent.json").write_text(json.dumps(fixture, indent=2) + "\n")
print("wrote independent v1 fixture")
