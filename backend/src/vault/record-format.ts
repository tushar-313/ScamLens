import { timingSafeEqual } from "node:crypto";
import { decodeCBOR, encodeCBOR } from "@levischuck/tiny-cbor";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToUuid, decodeBase64Url, uuidToBytes } from "./keyset-format.js";

export const MAX_ENVELOPE_BYTES = 24 * 1024;
export const MAX_RECORD_CIPHERTEXT_BYTES = 16_400;

export class InvalidRecordEnvelopeError extends Error {
  constructor() {
    super("Invalid record envelope");
  }
}

export interface ValidatedRecordEnvelope {
  bytes: Buffer;
  userId: string;
  recordId: string;
  revision: number;
  keySetId: string;
  fingerprint: Buffer;
  signature: Uint8Array;
  signatureInput: Uint8Array;
}

function isBytes(value: unknown, min: number, max = min): value is Uint8Array {
  return (
    value instanceof Uint8Array && value.length >= min && value.length <= max
  );
}

function decodeEnvelope(bytes: Buffer): ValidatedRecordEnvelope {
  if (bytes.length > MAX_ENVELOPE_BYTES) throw new InvalidRecordEnvelopeError();
  // tiny-cbor requires a Uint8Array, and does not accept Node Buffer objects.
  const decoded: unknown = decodeCBOR(new Uint8Array(bytes), {
    ctap2Canonical: true,
  });
  if (!Array.isArray(decoded) || decoded.length !== 2)
    throw new InvalidRecordEnvelopeError();
  const [core, signature] = decoded;
  if (!Array.isArray(core) || core.length !== 5 || !isBytes(signature, 3309))
    throw new InvalidRecordEnvelopeError();
  const [header, kemCiphertext, kdfSalt, nonce, ciphertextAndTag] = core;
  if (
    !Array.isArray(header) ||
    header.length !== 6 ||
    header[0] !== 1 ||
    !isBytes(header[1], 16) ||
    !isBytes(header[2], 16) ||
    !Number.isSafeInteger(header[3]) ||
    header[3] < 1 ||
    !isBytes(header[4], 16) ||
    !isBytes(header[5], 32) ||
    !isBytes(kemCiphertext, 1088) ||
    !isBytes(kdfSalt, 32) ||
    !isBytes(nonce, 12) ||
    !isBytes(ciphertextAndTag, 16, MAX_RECORD_CIPHERTEXT_BYTES)
  )
    throw new InvalidRecordEnvelopeError();
  // Re-encoding detects nonminimal integers/lengths, trailing bytes and broader
  // CBOR accepted by the decoder. The schema above permits only the v1 subset.
  if (!Buffer.from(encodeCBOR(decoded)).equals(bytes))
    throw new InvalidRecordEnvelopeError();
  return {
    bytes,
    userId: bytesToUuid(header[1]),
    recordId: bytesToUuid(header[2]),
    revision: header[3] as number,
    keySetId: bytesToUuid(header[4]),
    fingerprint: Buffer.from(header[5]),
    signature,
    signatureInput: encodeCBOR(["AV-record-sign-v1", core]),
  };
}

export function parseRecordEnvelope(encoded: unknown): ValidatedRecordEnvelope {
  if (
    typeof encoded !== "string" ||
    encoded.length > Math.ceil((MAX_ENVELOPE_BYTES * 4) / 3)
  )
    throw new InvalidRecordEnvelopeError();
  const bytes = decodeBase64Url(encoded, 1, MAX_ENVELOPE_BYTES);
  if (!bytes) throw new InvalidRecordEnvelopeError();
  try {
    return decodeEnvelope(bytes);
  } catch {
    throw new InvalidRecordEnvelopeError();
  }
}

export function parseStoredRecordEnvelope(
  bytes: Buffer,
): ValidatedRecordEnvelope {
  try {
    return decodeEnvelope(bytes);
  } catch {
    throw new InvalidRecordEnvelopeError();
  }
}

export function envelopeMatchesAccount(
  envelope: ValidatedRecordEnvelope,
  userId: string,
  keySetId: string,
  fingerprint: Uint8Array,
): boolean {
  return (
    envelope.userId === userId &&
    envelope.keySetId === keySetId &&
    fingerprint.length === 32 &&
    timingSafeEqual(envelope.fingerprint, Buffer.from(fingerprint))
  );
}

export function verifyRecordSignature(
  envelope: ValidatedRecordEnvelope,
  publicKey: Uint8Array,
): boolean {
  if (publicKey.length !== 1952) return false;
  try {
    return ml_dsa65.verify(
      envelope.signature,
      envelope.signatureInput,
      publicKey,
    );
  } catch {
    return false;
  }
}

export function parseRecordId(value: string): string | undefined {
  try {
    return bytesToUuid(uuidToBytes(value));
  } catch {
    return undefined;
  }
}
