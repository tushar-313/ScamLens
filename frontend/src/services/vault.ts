import {
  decodeEnvelope,
  encodeEnvelope,
  publicFingerprint,
  type KeyBundle,
  type RecoveryEnvelope,
} from "../lib/crypto/format";
import {
  confirmRecoveryWords,
  generateKeyBundle,
  generateRecoveryPhrase,
  openRecord,
  sealRecord,
  unwrapKeyBundle,
  wrapKeyBundle,
} from "../lib/crypto/foundation";

export interface VaultKeySetDto {
  schemaVersion: 1;
  keySetId: string;
  kemPublicKey: string;
  dsaPublicKey: string;
  fingerprintSha3_256: string;
  recoveryEnvelope: {
    schemaVersion: 1;
    keySetId: string;
    fingerprintSha3_256: string;
    salt: string;
    nonce: string;
    ciphertextAndTag: string;
  };
  createdAt?: string;
}

export interface VaultRecordMeta {
  recordId: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
}

export interface VaultRecordFull extends VaultRecordMeta {
  envelope: string;
}

export interface DecryptedVaultRecord {
  title: string;
  body: string;
  kind: "evidence-report" | "secret";
  savedAt: string;
}

const baseUrl =
  import.meta.env.VITE_API_BASE_URL ??
  (import.meta.env.DEV ? "http://127.0.0.1:3001" : undefined);

function apiUrl(path: string): string {
  if (!baseUrl) throw new Error("API URL is not configured");
  return `${baseUrl.replace(/\/$/, "")}${path}`;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + "=".repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replaceAll("-", "");
  if (hex.length !== 32) throw new Error("Invalid UUID");
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class VaultApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

async function vaultRequest<T>(
  path: string,
  init: { method?: string; body?: object } = {},
): Promise<T> {
  const res = await fetch(apiUrl(path), {
    method: init.method ?? "GET",
    credentials: "include",
    headers: init.body ? { "Content-Type": "application/json" } : undefined,
    body: init.body ? JSON.stringify(init.body) : undefined,
  });
  if (res.status === 204) return undefined as T;
  if (!res.ok) {
    const payload = (await res.json().catch(() => undefined)) as
      | { error?: { code?: string; message?: string } }
      | undefined;
    throw new VaultApiError(
      res.status,
      payload?.error?.code ?? "VAULT_ERROR",
      payload?.error?.message ?? "Vault request failed.",
    );
  }
  return (await res.json()) as T;
}

export const vaultApi = {
  getKeySet(): Promise<VaultKeySetDto> {
    return vaultRequest<VaultKeySetDto>("/vault/keyset");
  },

  registerKeySet(payload: VaultKeySetDto): Promise<{
    keySetId: string;
    fingerprintSha3_256: string;
    state: "key-setup-complete";
  }> {
    return vaultRequest("/vault/keyset", { method: "POST", body: payload });
  },

  listRecords(): Promise<{ records: VaultRecordMeta[] }> {
    return vaultRequest("/vault/records");
  },

  getRecord(recordId: string): Promise<VaultRecordFull> {
    return vaultRequest(`/vault/records/${encodeURIComponent(recordId)}`);
  },

  createRecord(envelope: string): Promise<{ recordId: string; revision: number }> {
    return vaultRequest("/vault/records", { method: "POST", body: { envelope } });
  },

  deleteRecord(recordId: string, expectedRevision: number): Promise<void> {
    return vaultRequest(`/vault/records/${encodeURIComponent(recordId)}`, {
      method: "DELETE",
      body: { expectedRevision },
    });
  },
};

export async function prepareNewKeySet(userId: string): Promise<{
  bundle: KeyBundle;
  mnemonic: string;
  keySetId: string;
  fingerprintHex: string;
  dto: VaultKeySetDto;
}> {
  const bundle = generateKeyBundle();
  const { mnemonic, entropy } = generateRecoveryPhrase();
  const keySetId = crypto.randomUUID();
  try {
    const wrapped = await wrapKeyBundle(
      uuidToBytes(userId),
      uuidToBytes(keySetId),
      entropy,
      bundle,
    );
    const fingerprintB64 = bytesToBase64Url(wrapped.fingerprint);
    const dto: VaultKeySetDto = {
      schemaVersion: 1,
      keySetId,
      kemPublicKey: bytesToBase64Url(bundle.kemPublicKey),
      dsaPublicKey: bytesToBase64Url(bundle.dsaPublicKey),
      fingerprintSha3_256: fingerprintB64,
      recoveryEnvelope: {
        schemaVersion: 1,
        keySetId,
        fingerprintSha3_256: fingerprintB64,
        salt: bytesToBase64Url(wrapped.salt),
        nonce: bytesToBase64Url(wrapped.nonce),
        ciphertextAndTag: bytesToBase64Url(wrapped.ciphertextAndTag),
      },
    };
    return {
      bundle,
      mnemonic,
      keySetId,
      fingerprintHex: bytesToHex(wrapped.fingerprint),
      dto,
    };
  } finally {
    entropy.fill(0);
  }
}

export function verifyMnemonicWords(
  mnemonic: string,
  answers: ReadonlyArray<{ index: number; word: string }>,
): boolean {
  return confirmRecoveryWords(mnemonic, answers);
}

export async function unlockKeyBundle(
  userId: string,
  mnemonic: string,
  keySet: VaultKeySetDto,
): Promise<KeyBundle> {
  const envelope: RecoveryEnvelope = {
    schemaVersion: 1,
    keySetId: uuidToBytes(keySet.recoveryEnvelope.keySetId),
    fingerprint: base64UrlToBytes(keySet.recoveryEnvelope.fingerprintSha3_256),
    salt: base64UrlToBytes(keySet.recoveryEnvelope.salt),
    nonce: base64UrlToBytes(keySet.recoveryEnvelope.nonce),
    ciphertextAndTag: base64UrlToBytes(
      keySet.recoveryEnvelope.ciphertextAndTag,
    ),
  };
  return unwrapKeyBundle(
    uuidToBytes(userId),
    mnemonic,
    envelope,
    base64UrlToBytes(keySet.kemPublicKey),
    base64UrlToBytes(keySet.dsaPublicKey),
  );
}

export async function encryptVaultPayload(
  userId: string,
  keySetId: string,
  bundle: KeyBundle,
  payload: DecryptedVaultRecord,
): Promise<{
  recordId: string;
  envelopeBase64Url: string;
  envelopeBytes: number;
  kemCiphertextBytes: number;
  signatureBytes: number;
  fingerprintHex: string;
}> {
  const recordId = crypto.randomUUID();
  const fingerprint = publicFingerprint(
    bundle.kemPublicKey,
    bundle.dsaPublicKey,
  );
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const envelope = await sealRecord(
    {
      userId: uuidToBytes(userId),
      recordId: uuidToBytes(recordId),
      revision: 1,
      keySetId: uuidToBytes(keySetId),
      fingerprint,
    },
    plaintext,
    bundle,
  );
  const encoded = encodeEnvelope(envelope);
  return {
    recordId,
    envelopeBase64Url: bytesToBase64Url(encoded),
    envelopeBytes: encoded.length,
    kemCiphertextBytes: envelope.kemCiphertext.length,
    signatureBytes: envelope.signature.length,
    fingerprintHex: bytesToHex(fingerprint),
  };
}

export async function decryptVaultPayload(
  envelopeBase64Url: string,
  bundle: KeyBundle,
): Promise<DecryptedVaultRecord> {
  const envelope = decodeEnvelope(base64UrlToBytes(envelopeBase64Url));
  const plaintext = await openRecord(envelope, bundle);
  const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as DecryptedVaultRecord;
  return parsed;
}
