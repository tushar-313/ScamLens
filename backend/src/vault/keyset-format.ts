import { createHash, timingSafeEqual } from "node:crypto";
import { encodeCBOR } from "@levischuck/tiny-cbor";
import { z } from "zod";

export const MAX_RECOVERY_CIPHERTEXT_BYTES = 12 * 1024;
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const base64urlPattern = /^[A-Za-z0-9_-]+$/;

const recoveryEnvelopeSchema = z.strictObject({
  schemaVersion: z.literal(1),
  keySetId: z.string().regex(uuidPattern),
  fingerprintSha3_256: z.string().max(43),
  salt: z.string().max(43),
  nonce: z.string().max(16),
  ciphertextAndTag: z.string().max(16_384),
});

const keySetSchema = z.strictObject({
  schemaVersion: z.literal(1),
  keySetId: z.string().regex(uuidPattern),
  kemPublicKey: z.string().max(1_579),
  dsaPublicKey: z.string().max(2_603),
  fingerprintSha3_256: z.string().max(43),
  recoveryEnvelope: recoveryEnvelopeSchema,
});

export interface ValidatedKeySet {
  keySetId: string;
  schemaVersion: 1;
  kemPublicKey: Buffer;
  dsaPublicKey: Buffer;
  fingerprint: Buffer;
  recoverySalt: Buffer;
  recoveryNonce: Buffer;
  recoveryCiphertext: Buffer;
}

export function uuidToBytes(uuid: string): Buffer {
  if (!uuidPattern.test(uuid)) throw new Error("Invalid UUID");
  return Buffer.from(uuid.replaceAll("-", ""), "hex");
}

export function bytesToUuid(bytes: Uint8Array): string {
  if (bytes.length !== 16) throw new Error("Invalid UUID bytes");
  const hex = Buffer.from(bytes).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function decodeBase64Url(
  value: string,
  minLength: number,
  maxLength = minLength,
): Buffer | undefined {
  if (
    !base64urlPattern.test(value) ||
    value.length > Math.ceil((maxLength * 4) / 3)
  )
    return undefined;
  const bytes = Buffer.from(value, "base64url");
  if (
    bytes.length < minLength ||
    bytes.length > maxLength ||
    bytes.toString("base64url") !== value
  )
    return undefined;
  return bytes;
}

export function publicFingerprint(
  kemPublicKey: Uint8Array,
  dsaPublicKey: Uint8Array,
): Buffer {
  if (kemPublicKey.length !== 1184 || dsaPublicKey.length !== 1952)
    throw new Error("Invalid public-key length");
  const descriptor = encodeCBOR(["AV-keyset-v1", kemPublicKey, dsaPublicKey]);
  return createHash("sha3-256").update(descriptor).digest();
}

export function validateKeySetRequest(
  input: unknown,
): ValidatedKeySet | undefined {
  const parsed = keySetSchema.safeParse(input);
  if (!parsed.success) return undefined;
  const value = parsed.data;
  const envelope = value.recoveryEnvelope;
  if (value.keySetId !== envelope.keySetId) return undefined;

  const kemPublicKey = decodeBase64Url(value.kemPublicKey, 1184);
  const dsaPublicKey = decodeBase64Url(value.dsaPublicKey, 1952);
  const fingerprint = decodeBase64Url(value.fingerprintSha3_256, 32);
  const envelopeFingerprint = decodeBase64Url(envelope.fingerprintSha3_256, 32);
  const recoverySalt = decodeBase64Url(envelope.salt, 32);
  const recoveryNonce = decodeBase64Url(envelope.nonce, 12);
  const recoveryCiphertext = decodeBase64Url(
    envelope.ciphertextAndTag,
    16,
    MAX_RECOVERY_CIPHERTEXT_BYTES,
  );
  if (
    !kemPublicKey ||
    !dsaPublicKey ||
    !fingerprint ||
    !envelopeFingerprint ||
    !recoverySalt ||
    !recoveryNonce ||
    !recoveryCiphertext
  )
    return undefined;

  const calculated = publicFingerprint(kemPublicKey, dsaPublicKey);
  if (
    !timingSafeEqual(fingerprint, calculated) ||
    !timingSafeEqual(envelopeFingerprint, calculated)
  )
    return undefined;

  return {
    keySetId: value.keySetId,
    schemaVersion: 1,
    kemPublicKey,
    dsaPublicKey,
    fingerprint: calculated,
    recoverySalt,
    recoveryNonce,
    recoveryCiphertext,
  };
}
