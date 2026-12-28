import assert from "node:assert/strict";
import test from "node:test";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  decodeCanonical,
  decodeEnvelope,
  encodeCanonical,
  encodeEnvelope,
  encodeHeader,
  encodePhraseRotation,
  encodeRecordAAD,
  encodeRecordInfo,
  encodeSignatureInput,
  encodeWrapAAD,
  encodeWrapInfo,
  publicFingerprint,
  type Header,
} from "./format";
import {
  confirmRecoveryWords,
  decodeRecoveryPhrase,
  decapsulate,
  encapsulate,
  generateKeyBundle,
  generateRecoveryPhrase,
  openRecord,
  sealRecord,
  signPhraseRotation,
  unwrapKeyBundle,
  verifyPhraseRotation,
  verifyRecord,
  wrapKeyBundle,
} from "./foundation";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const id = (n: number) => new Uint8Array(16).fill(n);
const text = new TextEncoder();

// RFC 8949 Appendix A examples: byte string h'01020304' and [1,2,3].
test("RFC 8949 encoding examples and strict decoding", () => {
  assert.equal(
    hex(encodeCanonical(new Uint8Array([1, 2, 3, 4]))),
    "4401020304",
  );
  assert.equal(hex(encodeCanonical([1, 2, 3])), "83010203");
  assert.deepEqual(
    decodeCanonical(Uint8Array.from([0x83, 1, 2, 3])),
    [1, 2, 3],
  );
  assert.throws(() => decodeCanonical(Uint8Array.from([0x18, 0x01]))); // non-minimal integer
  assert.throws(() => decodeCanonical(Uint8Array.from([0x9f, 1, 0xff]))); // indefinite array
  assert.throws(() => decodeCanonical(Uint8Array.from([1, 2]))); // trailing data
  assert.throws(() => decodeCanonical(Uint8Array.from([0xa0]))); // map outside v1 subset
  assert.throws(() => decodeCanonical(Uint8Array.from([0xf6]))); // null outside v1 subset
});

test("BIP-39 official zero-entropy 256-bit vector and confirmation", () => {
  // Trezor python-mnemonic English vectors.json: 32 zero bytes.
  const entropy = new Uint8Array(32);
  const phrase = `${Array(23).fill("abandon").join(" ")} art`;
  assert.equal(entropyToMnemonic(entropy, wordlist), phrase);
  assert.deepEqual(decodeRecoveryPhrase(phrase), entropy);
  assert.equal(
    confirmRecoveryWords(phrase, [
      { index: 0, word: "abandon" },
      { index: 23, word: "art" },
    ]),
    true,
  );
  assert.equal(
    confirmRecoveryWords(phrase, [
      { index: 0, word: "art" },
      { index: 23, word: "art" },
    ]),
    false,
  );
  assert.equal(
    confirmRecoveryWords(phrase, [
      { index: 0, word: "abandon" },
      { index: 0, word: "abandon" },
    ]),
    false,
  );
  assert.throws(() =>
    decodeRecoveryPhrase(`${Array(24).fill("abandon").join(" ")}`),
  );
  assert.throws(() => decodeRecoveryPhrase("abandon art"));
  const generated = generateRecoveryPhrase();
  assert.equal(generated.mnemonic.split(" ").length, 24);
  assert.deepEqual(decodeRecoveryPhrase(generated.mnemonic), generated.entropy);
});

test("domain separated v1 contexts differ and reject invalid header", () => {
  const h: Header = {
    userId: id(1),
    recordId: id(2),
    revision: 1,
    keySetId: id(3),
    fingerprint: new Uint8Array(32),
  };
  assert.notEqual(hex(encodeRecordAAD(h)), hex(encodeRecordInfo(h)));
  assert.notEqual(
    hex(encodeWrapAAD(h.userId, h.keySetId, h.fingerprint)),
    hex(encodeWrapInfo(h.userId, h.keySetId)),
  );
  assert.throws(() => encodeHeader({ ...h, revision: 0 }));
  assert.throws(() =>
    decodeEnvelope(
      encodeCanonical([
        [
          [2, h.userId, h.recordId, 1, h.keySetId, h.fingerprint],
          new Uint8Array(1088),
          new Uint8Array(32),
          new Uint8Array(12),
          new Uint8Array(16),
        ],
        new Uint8Array(3309),
      ]),
    ),
  );
});

test("ML-KEM, record seal/open, signature and GCM tamper checks", async () => {
  const bundle = generateKeyBundle();
  assert.equal(bundle.kemPublicKey.length, 1184);
  assert.equal(bundle.dsaPublicKey.length, 1952);
  const kem = encapsulate(bundle.kemPublicKey);
  assert.deepEqual(
    decapsulate(kem.kemCiphertext, bundle.kemSecretKey),
    kem.sharedSecret,
  );
  assert.throws(() => encapsulate(new Uint8Array(8)));
  const header: Header = {
    userId: id(1),
    recordId: id(2),
    revision: 1,
    keySetId: id(3),
    fingerprint: publicFingerprint(bundle.kemPublicKey, bundle.dsaPublicKey),
  };
  const plaintext = text.encode("test secret, never sent to API");
  const envelope = await sealRecord(header, plaintext, bundle);
  assert.equal(verifyRecord(envelope, bundle.dsaPublicKey), true);
  assert.deepEqual(
    await openRecord(decodeEnvelope(encodeEnvelope(envelope)), bundle),
    plaintext,
  );
  const changed = {
    ...envelope,
    ciphertextAndTag: envelope.ciphertextAndTag.slice(),
  };
  changed.ciphertextAndTag[0] ^= 1;
  assert.equal(verifyRecord(changed, bundle.dsaPublicKey), false);
  await assert.rejects(openRecord(changed, bundle));
  // Even a valid signature cannot make a modified GCM ciphertext decrypt.
  changed.signature = ml_dsa65.sign(
    encodeSignatureInput(changed),
    bundle.dsaSecretKey,
  );
  assert.equal(verifyRecord(changed, bundle.dsaPublicKey), true);
  await assert.rejects(openRecord(changed, bundle));
  await assert.rejects(
    openRecord({ ...envelope, header: { ...header, revision: 2 } }, bundle),
  );
});

test("key wrap, phrase unlock, public-key comparison and signed rotation", async () => {
  const bundle = generateKeyBundle();
  const phrase = generateRecoveryPhrase();
  const userId = id(4);
  const keySetId = id(5);
  const envelope = await wrapKeyBundle(
    userId,
    keySetId,
    phrase.entropy,
    bundle,
  );
  const unlocked = await unwrapKeyBundle(
    userId,
    phrase.mnemonic,
    envelope,
    bundle.kemPublicKey,
    bundle.dsaPublicKey,
  );
  assert.deepEqual(unlocked.kemSecretKey, bundle.kemSecretKey);
  await assert.rejects(
    unwrapKeyBundle(
      id(6),
      phrase.mnemonic,
      envelope,
      bundle.kemPublicKey,
      bundle.dsaPublicKey,
    ),
  );
  await assert.rejects(
    unwrapKeyBundle(
      userId,
      phrase.mnemonic,
      envelope,
      new Uint8Array(1184),
      bundle.dsaPublicKey,
    ),
  );
  const modified = {
    ...envelope,
    ciphertextAndTag: envelope.ciphertextAndTag.slice(),
  };
  modified.ciphertextAndTag[0] ^= 1;
  await assert.rejects(
    unwrapKeyBundle(
      userId,
      phrase.mnemonic,
      modified,
      bundle.kemPublicKey,
      bundle.dsaPublicKey,
    ),
  );
  await assert.rejects(
    unwrapKeyBundle(
      userId,
      phrase.mnemonic,
      { ...envelope, nonce: new Uint8Array(8) },
      bundle.kemPublicKey,
      bundle.dsaPublicKey,
    ),
  );
  const at = "2026-12-28T12:34:56.000Z";
  const sig = signPhraseRotation(userId, envelope, at, bundle.dsaSecretKey);
  assert.equal(
    verifyPhraseRotation(userId, envelope, at, sig, bundle.dsaPublicKey),
    true,
  );
  assert.equal(
    verifyPhraseRotation(
      userId,
      envelope,
      "2026-12-28T12:34:57.000Z",
      sig,
      bundle.dsaPublicKey,
    ),
    false,
  );
  assert.throws(() =>
    encodePhraseRotation(userId, envelope, "not-a-timestamp"),
  );
});

test("official RFC 5869 HKDF-SHA-256 test case 1 in Web Crypto", async () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = Uint8Array.from({ length: 13 }, (_, i) => i);
  const info = Uint8Array.from({ length: 10 }, (_, i) => 0xf0 + i);
  const material = await crypto.subtle.importKey("raw", ikm, "HKDF", false, [
    "deriveBits",
  ]);
  const result = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info },
      material,
      42 * 8,
    ),
  );
  assert.equal(
    hex(result),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  );
});

test("noble deterministic seed APIs are present for future official FIPS vectors", () => {
  assert.equal(ml_kem768.lengths.seed, 64);
  assert.equal(ml_dsa65.lengths.seed, 32);
});

// Published NIST ACVP FIPS 203/204 keyGen cases, copied without modifying expected outputs.
// Fixture files record source URL, group ID, and case ID.
test("NIST ACVP ML-KEM-768 and ML-DSA-65 key generation vectors", async () => {
  const kem = await import("./vectors/ML-KEM-keyGen-FIPS203.json");
  const dsa = await import("./vectors/ML-DSA-keyGen-FIPS204.json");
  const kemSeed = Buffer.from(kem.default.d + kem.default.z, "hex");
  const kemKeys = ml_kem768.keygen(kemSeed);
  assert.equal(hex(kemKeys.publicKey).toUpperCase(), kem.default.ek);
  assert.equal(hex(kemKeys.secretKey).toUpperCase(), kem.default.dk);
  const dsaKeys = ml_dsa65.keygen(Buffer.from(dsa.default.seed, "hex"));
  assert.equal(hex(dsaKeys.publicKey).toUpperCase(), dsa.default.pk);
  assert.equal(hex(dsaKeys.secretKey).toUpperCase(), dsa.default.sk);
});
