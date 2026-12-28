import {
  confirmRecoveryWords,
  decodeRecoveryPhrase,
  decapsulate,
  encapsulate,
  generateKeyBundle,
  generateRecoveryPhrase,
  hkdfKey,
  openRecord,
  sealRecord,
  unwrapKeyBundle,
  validateKeyBundle,
  verifyRecord,
  wrapKeyBundle,
} from "../../src/lib/crypto/foundation";
import {
  decodeCanonical,
  decodeEnvelope,
  encodeCanonical,
  encodeEnvelope,
  encodeRecordAAD,
  encodeRecordInfo,
  encodeSignatureInput,
  MAX_ENVELOPE_BYTES,
  publicFingerprint,
  type Header,
  type KeyBundle,
} from "../../src/lib/crypto/format";
import fixture from "../../src/lib/crypto/vectors/v1-independent.json";

function check(value: boolean): void {
  if (!value) throw new Error("Browser crypto assertion failed");
}
function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
async function rejects(
  operation: () => unknown | Promise<unknown>,
): Promise<void> {
  let rejected = false;
  try {
    await operation();
  } catch {
    rejected = true;
  }
  check(rejected);
}
function fromHex(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
function clearBundle(bundle: KeyBundle): void {
  bundle.kemSecretKey.fill(0);
  bundle.dsaSecretKey.fill(0);
}
function headerFor(bundle: KeyBundle): Header {
  return {
    userId: crypto.getRandomValues(new Uint8Array(16)),
    recordId: crypto.getRandomValues(new Uint8Array(16)),
    revision: 1,
    keySetId: crypto.getRandomValues(new Uint8Array(16)),
    fingerprint: publicFingerprint(bundle.kemPublicKey, bundle.dsaPublicKey),
  };
}

const checks: Record<string, () => void | Promise<void>> = {
  "secure-context": () => {
    check(window.isSecureContext);
    check(typeof crypto.getRandomValues === "function");
    check(typeof crypto.subtle?.deriveKey === "function");
    check(typeof crypto.subtle?.encrypt === "function");
  },
  mnemonic: async () => {
    const generated = generateRecoveryPhrase();
    let decoded: Uint8Array | undefined;
    let bundle: KeyBundle | undefined;
    let unlocked: KeyBundle | undefined;
    try {
      check(generated.mnemonic.split(" ").length === 24);
      check(
        confirmRecoveryWords(generated.mnemonic, [
          { index: 0, word: generated.mnemonic.split(" ")[0] },
          { index: 23, word: generated.mnemonic.split(" ")[23] },
        ]),
      );
      check(
        !confirmRecoveryWords(generated.mnemonic, [
          { index: 0, word: "notaword" },
          { index: 23, word: generated.mnemonic.split(" ")[23] },
        ]),
      );
      decoded = decodeRecoveryPhrase(generated.mnemonic);
      check(same(decoded, generated.entropy));
      bundle = generateKeyBundle();
      const userId = crypto.getRandomValues(new Uint8Array(16));
      const keySetId = crypto.getRandomValues(new Uint8Array(16));
      const wrapped = await wrapKeyBundle(userId, keySetId, decoded, bundle);
      unlocked = await unwrapKeyBundle(
        userId,
        generated.mnemonic,
        wrapped,
        bundle.kemPublicKey,
        bundle.dsaPublicKey,
      );
      check(same(unlocked.kemSecretKey, bundle.kemSecretKey));
    } finally {
      decoded?.fill(0);
      generated.entropy.fill(0);
      if (unlocked) clearBundle(unlocked);
      if (bundle) clearBundle(bundle);
    }
  },
  kem: () => {
    const bundle = generateKeyBundle();
    let shared: Uint8Array | undefined;
    let recovered: Uint8Array | undefined;
    try {
      const result = encapsulate(bundle.kemPublicKey);
      shared = result.sharedSecret;
      recovered = decapsulate(result.kemCiphertext, bundle.kemSecretKey);
      check(same(shared, recovered));
    } finally {
      shared?.fill(0);
      recovered?.fill(0);
      clearBundle(bundle);
    }
  },
  "hkdf-aes": async () => {
    // RFC 5869 SHA-256 case 1: compare the production derived key through AES-GCM.
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = Uint8Array.from({ length: 13 }, (_, i) => i);
    const info = Uint8Array.from({ length: 10 }, (_, i) => 0xf0 + i);
    try {
      const material = await crypto.subtle.importKey(
        "raw",
        ikm,
        "HKDF",
        false,
        ["deriveBits"],
      );
      const bits = new Uint8Array(
        await crypto.subtle.deriveBits(
          { name: "HKDF", hash: "SHA-256", salt, info },
          material,
          42 * 8,
        ),
      );
      try {
        check(
          hex(bits) ===
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        const key = await hkdfKey(ikm, salt, info);
        const reference = await crypto.subtle.importKey(
          "raw",
          bits.slice(0, 32),
          "AES-GCM",
          false,
          ["encrypt"],
        );
        check(key.extractable === false);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const aad = new Uint8Array([1, 2]);
        const plaintext = new Uint8Array([3, 4, 5]);
        const params = {
          name: "AES-GCM",
          iv,
          additionalData: aad,
          tagLength: 128,
        };
        const actual = new Uint8Array(
          await crypto.subtle.encrypt(params, key, plaintext),
        );
        const expected = new Uint8Array(
          await crypto.subtle.encrypt(params, reference, plaintext),
        );
        check(same(actual, expected));
        check(
          same(
            new Uint8Array(await crypto.subtle.decrypt(params, key, actual)),
            plaintext,
          ),
        );
        const tampered = actual.slice();
        tampered[0] ^= 1;
        await rejects(() => crypto.subtle.decrypt(params, key, tampered));
      } finally {
        bits.fill(0);
      }
    } finally {
      ikm.fill(0);
    }
  },
  "cbor-sign-record": async () => {
    const bundle = generateKeyBundle();
    try {
      const header = headerFor(bundle);
      const plaintext = new TextEncoder().encode(
        "disposable browser test data",
      );
      const envelope = await sealRecord(header, plaintext, bundle);
      check(verifyRecord(envelope, bundle.dsaPublicKey));
      const bytes = encodeEnvelope(envelope);
      const decoded = decodeEnvelope(bytes);
      check(same(encodeEnvelope(decoded), bytes));
      check(same(await openRecord(decoded, bundle), plaintext));
      check(hex(encodeCanonical([1, 2, 3])) === "83010203");
      check(same(encodeCanonical(decodeCanonical(bytes)), bytes));
      const badSignature = { ...decoded, signature: decoded.signature.slice() };
      badSignature.signature[0] ^= 1;
      check(!verifyRecord(badSignature, bundle.dsaPublicKey));
      await rejects(() => openRecord(badSignature, bundle));
    } finally {
      clearBundle(bundle);
    }
  },
  "v1-fixture": async () => {
    const bundle: KeyBundle = {
      kemSecretKey: fromHex(fixture.kemSecretKeyHex),
      dsaSecretKey: fromHex(fixture.dsaSecretKeyHex),
      kemPublicKey: fromHex(fixture.kemPublicKeyHex),
      dsaPublicKey: fromHex(fixture.dsaPublicKeyHex),
    };
    try {
      const bytes = fromHex(fixture.envelopeHex);
      const envelope = decodeEnvelope(bytes);
      check(hex(encodeEnvelope(envelope)) === fixture.envelopeHex);
      check(hex(encodeRecordAAD(envelope.header)) === fixture.recordAadHex);
      check(hex(encodeRecordInfo(envelope.header)) === fixture.recordInfoHex);
      check(hex(encodeSignatureInput(envelope)) === fixture.signatureInputHex);
      check(verifyRecord(envelope, bundle.dsaPublicKey));
      const plaintext = await openRecord(envelope, bundle);
      try {
        check(hex(plaintext) === fixture.plaintextHex);
      } finally {
        plaintext.fill(0);
      }
    } finally {
      clearBundle(bundle);
    }
  },
  rejection: async () => {
    const bundle = generateKeyBundle();
    try {
      const header = headerFor(bundle);
      const envelope = await sealRecord(
        header,
        new TextEncoder().encode("disposable rejection test"),
        bundle,
      );
      const changed = {
        ...envelope,
        ciphertextAndTag: envelope.ciphertextAndTag.slice(),
      };
      changed.ciphertextAndTag[0] ^= 1;
      check(!verifyRecord(changed, bundle.dsaPublicKey));
      await rejects(() => openRecord(changed, bundle));
      const damaged = {
        ...bundle,
        kemSecretKey: bundle.kemSecretKey.slice(),
      };
      try {
        damaged.kemSecretKey[0] ^= 1;
        await rejects(() => validateKeyBundle(damaged));
        await rejects(() => openRecord(envelope, damaged));
      } finally {
        damaged.kemSecretKey.fill(0);
      }
      await rejects(() => decodeCanonical(new Uint8Array([0x18, 0x01])));
      await rejects(() => decodeCanonical(new Uint8Array([0x9f, 1, 0xff])));
      await rejects(() =>
        decodeCanonical(new Uint8Array(MAX_ENVELOPE_BYTES + 1)),
      );
      await rejects(() => decodeEnvelope(new Uint8Array([0x81, 0x00])));
    } finally {
      clearBundle(bundle);
    }
  },
};

declare global {
  interface Window {
    __aegisCryptoChecks: { run: (name: string) => Promise<boolean> };
  }
}

window.__aegisCryptoChecks = {
  async run(name: string): Promise<boolean> {
    try {
      const checkCase = checks[name];
      if (!checkCase) throw new Error("Unknown browser check");
      await checkCase();
      return true;
    } catch {
      // The runner must never receive or log phrase, key, or plaintext values.
      throw new Error(`Browser crypto check failed: ${name}`);
    }
  },
};
