import { decodeCBOR, encodeCBOR, type CBORType } from "@levischuck/tiny-cbor";
import { sha3_256 } from "@noble/hashes/sha3.js";

export type Header = {
  userId: Uint8Array;
  recordId: Uint8Array;
  revision: number;
  keySetId: Uint8Array;
  fingerprint: Uint8Array;
};
export type RecordCore = {
  header: Header;
  kemCiphertext: Uint8Array;
  kdfSalt: Uint8Array;
  nonce: Uint8Array;
  ciphertextAndTag: Uint8Array;
};
export type RecordEnvelope = RecordCore & { signature: Uint8Array };
export type KeyBundle = {
  kemSecretKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  kemPublicKey: Uint8Array;
  dsaPublicKey: Uint8Array;
};
export type RecoveryEnvelope = {
  schemaVersion: 1;
  keySetId: Uint8Array;
  fingerprint: Uint8Array;
  salt: Uint8Array;
  nonce: Uint8Array;
  ciphertextAndTag: Uint8Array;
};

// 16 KiB is enough for an MVP text secret plus encrypted title and type.
export const MAX_RECORD_PLAINTEXT_BYTES = 16 * 1024;
export const MAX_RECORD_CIPHERTEXT_BYTES = MAX_RECORD_PLAINTEXT_BYTES + 16;
export const MAX_ENVELOPE_BYTES = 24 * 1024;
export const MAX_RECOVERY_CIPHERTEXT_BYTES = 12 * 1024;

export function requireBytes(
  value: unknown,
  length?: number,
): asserts value is Uint8Array {
  if (
    !(value instanceof Uint8Array) ||
    (length !== undefined && value.length !== length)
  )
    throw new Error("Invalid byte string length or type");
}
function requireUint(value: unknown): asserts value is number {
  if (!Number.isSafeInteger(value) || (value as number) < 0)
    throw new Error("Invalid unsigned integer");
}
function requireArray(
  value: unknown,
  length: number,
): asserts value is CBORType[] {
  if (!Array.isArray(value) || value.length !== length)
    throw new Error("Invalid CBOR array");
}
function requireLabel(value: unknown, label: string): void {
  if (value !== label) throw new Error("Invalid domain label");
}
function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
function validateCborValue(value: CBORType): void {
  // v1 permits only fixed arrays, unsigned safe integers, text and byte strings.
  if (Array.isArray(value)) value.forEach(validateCborValue);
  else if (!(value instanceof Uint8Array) && typeof value !== "string")
    requireUint(value);
}
export function encodeCanonical(value: CBORType): Uint8Array {
  validateCborValue(value);
  return encodeCBOR(value);
}
export function decodeCanonical(bytes: Uint8Array): CBORType {
  requireBytes(bytes);
  if (bytes.length > MAX_ENVELOPE_BYTES)
    throw new Error("CBOR input too large");
  const value = decodeCBOR(bytes, { ctap2Canonical: true });
  const reencoded = encodeCanonical(value);
  try {
    if (!equal(reencoded, bytes)) throw new Error("Non-deterministic CBOR");
  } finally {
    reencoded.fill(0);
  }
  return value;
}
export function encodeHeader(h: Header): CBORType[] {
  requireBytes(h.userId, 16);
  requireBytes(h.recordId, 16);
  requireUint(h.revision);
  if (h.revision < 1) throw new Error("Invalid revision");
  requireBytes(h.keySetId, 16);
  requireBytes(h.fingerprint, 32);
  return [1, h.userId, h.recordId, h.revision, h.keySetId, h.fingerprint];
}
export function decodeHeader(value: unknown): Header {
  requireArray(value, 6);
  if (value[0] !== 1) throw new Error("Unsupported record version");
  const [, userId, recordId, revision, keySetId, fingerprint] = value;
  requireBytes(userId, 16);
  requireBytes(recordId, 16);
  requireUint(revision);
  if (revision < 1) throw new Error("Invalid revision");
  requireBytes(keySetId, 16);
  requireBytes(fingerprint, 32);
  return { userId, recordId, revision, keySetId, fingerprint };
}
export function encodePublicDescriptor(
  kemPublicKey: Uint8Array,
  dsaPublicKey: Uint8Array,
): Uint8Array {
  requireBytes(kemPublicKey, 1184);
  requireBytes(dsaPublicKey, 1952);
  return encodeCanonical(["AV-keyset-v1", kemPublicKey, dsaPublicKey]);
}
export function publicFingerprint(
  kemPublicKey: Uint8Array,
  dsaPublicKey: Uint8Array,
): Uint8Array {
  return sha3_256(encodePublicDescriptor(kemPublicKey, dsaPublicKey));
}
export function encodeWrapAAD(
  userId: Uint8Array,
  keySetId: Uint8Array,
  fingerprint: Uint8Array,
): Uint8Array {
  requireBytes(userId, 16);
  requireBytes(keySetId, 16);
  requireBytes(fingerprint, 32);
  return encodeCanonical(["AV-wrap-aad-v1", userId, keySetId, fingerprint]);
}
export function encodeWrapInfo(
  userId: Uint8Array,
  keySetId: Uint8Array,
): Uint8Array {
  requireBytes(userId, 16);
  requireBytes(keySetId, 16);
  return encodeCanonical(["AV-key-wrap-v1", userId, keySetId]);
}
export function encodeRecordAAD(header: Header): Uint8Array {
  return encodeCanonical(["AV-record-aad-v1", encodeHeader(header)]);
}
export function encodeRecordInfo(header: Header): Uint8Array {
  return encodeCanonical(["AV-record-key-v1", encodeHeader(header)]);
}
export function encodeCore(core: RecordCore): CBORType[] {
  requireBytes(core.kemCiphertext, 1088);
  requireBytes(core.kdfSalt, 32);
  requireBytes(core.nonce, 12);
  requireBytes(core.ciphertextAndTag);
  if (
    core.ciphertextAndTag.length < 16 ||
    core.ciphertextAndTag.length > MAX_RECORD_CIPHERTEXT_BYTES
  )
    throw new Error("Invalid record ciphertext length");
  return [
    encodeHeader(core.header),
    core.kemCiphertext,
    core.kdfSalt,
    core.nonce,
    core.ciphertextAndTag,
  ];
}
export function encodeSignatureInput(core: RecordCore): Uint8Array {
  return encodeCanonical(["AV-record-sign-v1", encodeCore(core)]);
}
export function encodeEnvelope(envelope: RecordEnvelope): Uint8Array {
  requireBytes(envelope.signature, 3309);
  const encoded = encodeCanonical([encodeCore(envelope), envelope.signature]);
  if (encoded.length > MAX_ENVELOPE_BYTES)
    throw new Error("Record envelope too large");
  return encoded;
}
export function decodeEnvelope(bytes: Uint8Array): RecordEnvelope {
  const envelope = decodeCanonical(bytes);
  requireArray(envelope, 2);
  const [core, signature] = envelope;
  requireArray(core, 5);
  requireBytes(signature, 3309);
  const header = decodeHeader(core[0]);
  const [, kemCiphertext, kdfSalt, nonce, ciphertextAndTag] = core;
  requireBytes(kemCiphertext, 1088);
  requireBytes(kdfSalt, 32);
  requireBytes(nonce, 12);
  requireBytes(ciphertextAndTag);
  if (
    ciphertextAndTag.length < 16 ||
    ciphertextAndTag.length > MAX_RECORD_CIPHERTEXT_BYTES
  )
    throw new Error("Invalid record ciphertext length");
  return { header, kemCiphertext, kdfSalt, nonce, ciphertextAndTag, signature };
}
export function encodePrivateBundle(bundle: KeyBundle): Uint8Array {
  requireBytes(bundle.kemSecretKey, 2400);
  requireBytes(bundle.dsaSecretKey, 4032);
  requireBytes(bundle.kemPublicKey, 1184);
  requireBytes(bundle.dsaPublicKey, 1952);
  return encodeCanonical([
    "AV-private-v1",
    bundle.kemSecretKey,
    bundle.dsaSecretKey,
    bundle.kemPublicKey,
    bundle.dsaPublicKey,
  ]);
}
export function decodePrivateBundle(bytes: Uint8Array): KeyBundle {
  const value = decodeCanonical(bytes);
  try {
    requireArray(value, 5);
    requireLabel(value[0], "AV-private-v1");
    const [, kemSecretKey, dsaSecretKey, kemPublicKey, dsaPublicKey] = value;
    requireBytes(kemSecretKey, 2400);
    requireBytes(dsaSecretKey, 4032);
    requireBytes(kemPublicKey, 1184);
    requireBytes(dsaPublicKey, 1952);
    return { kemSecretKey, dsaSecretKey, kemPublicKey, dsaPublicKey };
  } catch (error) {
    if (Array.isArray(value))
      for (const item of value) if (item instanceof Uint8Array) item.fill(0);
    throw error;
  }
}
export function encodePhraseRotation(
  userId: Uint8Array,
  envelope: RecoveryEnvelope,
  expectedUpdatedAt: string,
): Uint8Array {
  requireBytes(userId, 16);
  requireBytes(envelope.keySetId, 16);
  requireBytes(envelope.fingerprint, 32);
  requireBytes(envelope.salt, 32);
  requireBytes(envelope.nonce, 12);
  requireBytes(envelope.ciphertextAndTag);
  if (
    envelope.schemaVersion !== 1 ||
    envelope.ciphertextAndTag.length < 16 ||
    envelope.ciphertextAndTag.length > MAX_RECOVERY_CIPHERTEXT_BYTES ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(expectedUpdatedAt)
  )
    throw new Error("Invalid rotation data");
  return encodeCanonical([
    "AV-phrase-rotate-v1",
    envelope.schemaVersion,
    userId,
    envelope.keySetId,
    envelope.fingerprint,
    expectedUpdatedAt,
    envelope.salt,
    envelope.nonce,
    envelope.ciphertextAndTag,
  ]);
}
