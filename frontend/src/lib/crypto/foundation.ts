import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { equalBytes } from "@noble/post-quantum/utils.js";
import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import {
  decodePrivateBundle,
  encodePrivateBundle,
  encodePhraseRotation,
  encodeRecordAAD,
  encodeRecordInfo,
  encodeSignatureInput,
  encodeWrapAAD,
  encodeWrapInfo,
  publicFingerprint,
  requireBytes,
  MAX_RECORD_PLAINTEXT_BYTES,
  MAX_RECOVERY_CIPHERTEXT_BYTES,
  type Header,
  type KeyBundle,
  type RecordCore,
  type RecordEnvelope,
  type RecoveryEnvelope,
} from "./format";

const subtle = globalThis.crypto.subtle;
function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}
function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
export async function hkdfKey(
  secret: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
): Promise<CryptoKey> {
  const secretCopy = new Uint8Array(secret);
  try {
    const material = await subtle.importKey("raw", secretCopy, "HKDF", false, [
      "deriveKey",
    ]);
    return await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(salt),
        info: new Uint8Array(info),
      },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    secretCopy.fill(0);
  }
}
async function encrypt(
  key: CryptoKey,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const plaintextCopy = new Uint8Array(plaintext);
  try {
    return new Uint8Array(
      await subtle.encrypt(
        {
          name: "AES-GCM",
          iv: new Uint8Array(nonce),
          additionalData: new Uint8Array(aad),
          tagLength: 128,
        },
        key,
        plaintextCopy,
      ),
    );
  } finally {
    plaintextCopy.fill(0);
  }
}
async function decrypt(
  key: CryptoKey,
  nonce: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  return new Uint8Array(
    await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(nonce),
        additionalData: new Uint8Array(aad),
        tagLength: 128,
      },
      key,
      new Uint8Array(ciphertext),
    ),
  );
}
export function generateKeyBundle(): KeyBundle {
  const kem = ml_kem768.keygen();
  const dsa = ml_dsa65.keygen();
  return {
    kemSecretKey: kem.secretKey,
    kemPublicKey: kem.publicKey,
    dsaSecretKey: dsa.secretKey,
    dsaPublicKey: dsa.publicKey,
  };
}
export function encapsulate(publicKey: Uint8Array): {
  kemCiphertext: Uint8Array;
  sharedSecret: Uint8Array;
} {
  requireBytes(publicKey, 1184);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  return { kemCiphertext: cipherText, sharedSecret };
}
export function decapsulate(
  kemCiphertext: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  requireBytes(kemCiphertext, 1088);
  requireBytes(secretKey, 2400);
  return ml_kem768.decapsulate(kemCiphertext, secretKey);
}
export function signRecord(
  core: RecordCore,
  secretKey: Uint8Array,
): Uint8Array {
  requireBytes(secretKey, 4032);
  return ml_dsa65.sign(encodeSignatureInput(core), secretKey);
}
export function verifyRecord(
  envelope: RecordEnvelope,
  publicKey: Uint8Array,
): boolean {
  requireBytes(publicKey, 1952);
  requireBytes(envelope.signature, 3309);
  return ml_dsa65.verify(
    envelope.signature,
    encodeSignatureInput(envelope),
    publicKey,
  );
}
export function generateRecoveryPhrase(): {
  mnemonic: string;
  entropy: Uint8Array;
} {
  const entropy = randomBytes(32);
  return { entropy, mnemonic: entropyToMnemonic(entropy, wordlist) };
}
export function decodeRecoveryPhrase(mnemonic: string): Uint8Array {
  if (
    typeof mnemonic !== "string" ||
    mnemonic.trim().split(/\s+/u).length !== 24
  )
    throw new Error("Expected 24 BIP-39 words");
  try {
    const entropy = mnemonicToEntropy(mnemonic.trim(), wordlist);
    requireBytes(entropy, 32);
    return entropy;
  } catch {
    // Do not propagate library errors containing an entered mnemonic word.
    throw new Error("Invalid recovery phrase");
  }
}

export function validateKeyBundle(bundle: KeyBundle): void {
  requireBytes(bundle.kemSecretKey, 2400);
  requireBytes(bundle.dsaSecretKey, 4032);
  requireBytes(bundle.kemPublicKey, 1184);
  requireBytes(bundle.dsaPublicKey, 1952);
  if (
    !same(ml_kem768.getPublicKey(bundle.kemSecretKey), bundle.kemPublicKey) ||
    !same(ml_dsa65.getPublicKey(bundle.dsaSecretKey), bundle.dsaPublicKey)
  )
    throw new Error("Private-key bundle mismatch");
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(
    bundle.kemPublicKey,
  );
  let recovered: Uint8Array | undefined;
  try {
    recovered = ml_kem768.decapsulate(cipherText, bundle.kemSecretKey);
    if (!equalBytes(sharedSecret, recovered))
      throw new Error("Private-key bundle mismatch");
  } finally {
    sharedSecret.fill(0);
    recovered?.fill(0);
  }
  const selfTestMessage = new TextEncoder().encode("AV-key-self-test-v1");
  const signature = ml_dsa65.sign(selfTestMessage, bundle.dsaSecretKey);
  try {
    if (!ml_dsa65.verify(signature, selfTestMessage, bundle.dsaPublicKey))
      throw new Error("Private-key bundle mismatch");
  } finally {
    signature.fill(0);
  }
}
export function confirmRecoveryWords(
  mnemonic: string,
  answers: ReadonlyArray<{ index: number; word: string }>,
): boolean {
  let entropy: Uint8Array;
  try {
    entropy = decodeRecoveryPhrase(mnemonic);
  } catch {
    return false;
  }
  try {
    const words = mnemonic.split(" ");
    if (
      words.length !== 24 ||
      answers.length < 2 ||
      new Set(answers.map((a) => a.index)).size !== answers.length
    )
      return false;
    return answers.every(
      ({ index, word }) =>
        Number.isInteger(index) &&
        index >= 0 &&
        index < 24 &&
        words[index] === word,
    );
  } finally {
    entropy.fill(0);
  }
}
export async function sealRecord(
  header: Header,
  plaintext: Uint8Array,
  bundle: KeyBundle,
): Promise<RecordEnvelope> {
  requireBytes(plaintext);
  if (plaintext.length > MAX_RECORD_PLAINTEXT_BYTES)
    throw new Error("Record plaintext too large");
  validateKeyBundle(bundle);
  if (
    !same(
      header.fingerprint,
      publicFingerprint(bundle.kemPublicKey, bundle.dsaPublicKey),
    )
  )
    throw new Error("Key fingerprint mismatch");
  const { kemCiphertext, sharedSecret } = encapsulate(bundle.kemPublicKey);
  const kdfSalt = randomBytes(32);
  const nonce = randomBytes(12);
  try {
    const key = await hkdfKey(sharedSecret, kdfSalt, encodeRecordInfo(header));
    const ciphertextAndTag = await encrypt(
      key,
      nonce,
      encodeRecordAAD(header),
      plaintext,
    );
    const core = { header, kemCiphertext, kdfSalt, nonce, ciphertextAndTag };
    return { ...core, signature: signRecord(core, bundle.dsaSecretKey) };
  } finally {
    sharedSecret.fill(0);
  }
}
export async function openRecord(
  envelope: RecordEnvelope,
  bundle: KeyBundle,
): Promise<Uint8Array> {
  if (
    !same(
      envelope.header.fingerprint,
      publicFingerprint(bundle.kemPublicKey, bundle.dsaPublicKey),
    )
  )
    throw new Error("Key fingerprint mismatch");
  if (!verifyRecord(envelope, bundle.dsaPublicKey))
    throw new Error("Invalid record signature");
  validateKeyBundle(bundle);
  const sharedSecret = decapsulate(envelope.kemCiphertext, bundle.kemSecretKey);
  try {
    const key = await hkdfKey(
      sharedSecret,
      envelope.kdfSalt,
      encodeRecordInfo(envelope.header),
    );
    return await decrypt(
      key,
      envelope.nonce,
      encodeRecordAAD(envelope.header),
      envelope.ciphertextAndTag,
    );
  } finally {
    sharedSecret.fill(0);
  }
}
export async function wrapKeyBundle(
  userId: Uint8Array,
  keySetId: Uint8Array,
  entropy: Uint8Array,
  bundle: KeyBundle,
): Promise<RecoveryEnvelope> {
  requireBytes(entropy, 32);
  validateKeyBundle(bundle);
  const fingerprint = publicFingerprint(
    bundle.kemPublicKey,
    bundle.dsaPublicKey,
  );
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const key = await hkdfKey(entropy, salt, encodeWrapInfo(userId, keySetId));
  const privateBytes = encodePrivateBundle(bundle);
  let ciphertextAndTag: Uint8Array;
  try {
    ciphertextAndTag = await encrypt(
      key,
      nonce,
      encodeWrapAAD(userId, keySetId, fingerprint),
      privateBytes,
    );
  } finally {
    privateBytes.fill(0);
  }
  return {
    schemaVersion: 1,
    keySetId,
    fingerprint,
    salt,
    nonce,
    ciphertextAndTag,
  };
}
export async function unwrapKeyBundle(
  userId: Uint8Array,
  mnemonic: string,
  envelope: RecoveryEnvelope,
  expectedKemPublicKey: Uint8Array,
  expectedDsaPublicKey: Uint8Array,
): Promise<KeyBundle> {
  if (envelope.schemaVersion !== 1)
    throw new Error("Unsupported recovery version");
  requireBytes(envelope.salt, 32);
  requireBytes(envelope.nonce, 12);
  requireBytes(envelope.ciphertextAndTag);
  if (envelope.ciphertextAndTag.length < 16) throw new Error("Missing GCM tag");
  if (envelope.ciphertextAndTag.length > MAX_RECOVERY_CIPHERTEXT_BYTES)
    throw new Error("Recovery envelope too large");
  const entropy = decodeRecoveryPhrase(mnemonic);
  try {
    const key = await hkdfKey(
      entropy,
      envelope.salt,
      encodeWrapInfo(userId, envelope.keySetId),
    );
    const plaintext = await decrypt(
      key,
      envelope.nonce,
      encodeWrapAAD(userId, envelope.keySetId, envelope.fingerprint),
      envelope.ciphertextAndTag,
    );
    try {
      const bundle = decodePrivateBundle(plaintext);
      try {
        if (
          !same(bundle.kemPublicKey, expectedKemPublicKey) ||
          !same(bundle.dsaPublicKey, expectedDsaPublicKey) ||
          !same(
            envelope.fingerprint,
            publicFingerprint(bundle.kemPublicKey, bundle.dsaPublicKey),
          )
        )
          throw new Error("Private-key bundle mismatch");
        validateKeyBundle(bundle);
      } catch {
        bundle.kemSecretKey.fill(0);
        bundle.dsaSecretKey.fill(0);
        throw new Error("Private-key bundle mismatch");
      }
      return bundle;
    } finally {
      plaintext.fill(0);
    }
  } finally {
    entropy.fill(0);
  }
}
export function signPhraseRotation(
  userId: Uint8Array,
  envelope: RecoveryEnvelope,
  expectedUpdatedAt: string,
  secretKey: Uint8Array,
): Uint8Array {
  requireBytes(secretKey, 4032);
  return ml_dsa65.sign(
    encodePhraseRotation(userId, envelope, expectedUpdatedAt),
    secretKey,
  );
}
export function verifyPhraseRotation(
  userId: Uint8Array,
  envelope: RecoveryEnvelope,
  expectedUpdatedAt: string,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  requireBytes(signature, 3309);
  requireBytes(publicKey, 1952);
  return ml_dsa65.verify(
    signature,
    encodePhraseRotation(userId, envelope, expectedUpdatedAt),
    publicKey,
  );
}
