import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { KeyBundle } from "../../lib/crypto/format";
import { generateKeyBundle } from "../../lib/crypto/foundation";
import type { AccountSession } from "../../services/auth";
import type { TrustAnalysisResult, TrustStatus } from "../../services/trust";
import {
  decryptVaultPayload,
  encryptVaultPayload,
  prepareNewKeySet,
  unlockKeyBundle,
  vaultApi,
  VaultApiError,
  verifyMnemonicWords,
  type DecryptedVaultRecord,
  type VaultKeySetDto,
  type VaultRecordMeta,
} from "../../services/vault";
import AuthPanel from "../auth/AuthPanel";
import ProofCardPanel from "./ProofCardPanel";

interface Props {
  draft: { title: string; body: string } | null;
  proofSource?: TrustAnalysisResult | null;
  onClearDraft: () => void;
  status: TrustStatus | null;
}

interface SandboxResult {
  envelopePreview: string;
  envelopeBytes: number;
  kemCiphertextBytes: number;
  signatureBytes: number;
  fingerprintHex: string;
  verifiedDecrypted: DecryptedVaultRecord;
}

export default function VaultPanel({
  draft,
  proofSource,
  onClearDraft,
  status,
}: Props) {
  const [session, setSession] = useState<AccountSession | null>(null);
  const [keySet, setKeySet] = useState<VaultKeySetDto | null>(null);
  const [bundle, setBundle] = useState<KeyBundle | null>(null);
  const [records, setRecords] = useState<VaultRecordMeta[]>([]);
  const [opened, setOpened] = useState<Record<string, DecryptedVaultRecord>>({});
  const [vaultNotice, setVaultNotice] = useState("");
  const [busy, setBusy] = useState(false);

  // Key setup flow
  const [pendingSetup, setPendingSetup] = useState<{
    bundle: KeyBundle;
    mnemonic: string;
    keySetId: string;
    fingerprintHex: string;
    dto: VaultKeySetDto;
    checkIndexes: [number, number];
  } | null>(null);
  const [wordA, setWordA] = useState("");
  const [wordB, setWordB] = useState("");

  // Unlock flow
  const [unlockMnemonic, setUnlockMnemonic] = useState("");

  // Record editor
  const [title, setTitle] = useState(draft?.title ?? "");
  const [body, setBody] = useState(draft?.body ?? "");

  // Local browser-only PQC Sandbox (works without Postgres!)
  const [sandboxBusy, setSandboxBusy] = useState(false);
  const [sandboxResult, setSandboxResult] = useState<SandboxResult | null>(null);
  const [sandboxError, setSandboxError] = useState("");

  useEffect(() => {
    if (draft) {
      setTitle(draft.title);
      setBody(draft.body);
    }
  }, [draft]);

  const handleSessionChange = useCallback((next: AccountSession | null) => {
    setSession(next);
    if (!next) {
      setKeySet(null);
      setBundle(null);
      setRecords([]);
      setOpened({});
      setPendingSetup(null);
    }
  }, []);

  useEffect(() => {
    if (!session || session.state !== "key-setup-complete") return;
    void vaultApi
      .getKeySet()
      .then((dto) => setKeySet(dto))
      .catch(() => setKeySet(null));
    void vaultApi
      .listRecords()
      .then((res) => setRecords(res.records))
      .catch(() => setRecords([]));
  }, [session]);

  async function startKeySetup() {
    if (!session) return;
    setBusy(true);
    setVaultNotice("");
    try {
      const prepared = await prepareNewKeySet(session.userId);
      setPendingSetup({ ...prepared, checkIndexes: [2, 11] });
      setWordA("");
      setWordB("");
    } catch {
      setVaultNotice("Could not generate post-quantum keys in this browser.");
    } finally {
      setBusy(false);
    }
  }

  async function confirmAndRegisterKeys(event: FormEvent) {
    event.preventDefault();
    if (!pendingSetup || !session) return;
    const [idxA, idxB] = pendingSetup.checkIndexes;
    const ok = verifyMnemonicWords(pendingSetup.mnemonic, [
      { index: idxA, word: wordA.trim().toLowerCase() },
      { index: idxB, word: wordB.trim().toLowerCase() },
    ]);
    if (!ok) {
      setVaultNotice(
        `Confirmation words did not match words #${idxA + 1} and #${idxB + 1}.`,
      );
      return;
    }
    setBusy(true);
    setVaultNotice("");
    try {
      await vaultApi.registerKeySet(pendingSetup.dto);
      setKeySet(pendingSetup.dto);
      setBundle(pendingSetup.bundle);
      setSession({ ...session, state: "key-setup-complete" });
      setPendingSetup(null);
      setVaultNotice(
        "PQC keyset registered (ML-KEM-768 + ML-DSA-65). Vault unlocked in memory.",
      );
    } catch (err) {
      setVaultNotice(
        err instanceof VaultApiError ? err.message : "Key registration failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function unlockVault(event: FormEvent) {
    event.preventDefault();
    if (!session || !keySet) return;
    setBusy(true);
    setVaultNotice("");
    try {
      const unlocked = await unlockKeyBundle(
        session.userId,
        unlockMnemonic.trim().toLowerCase(),
        keySet,
      );
      setBundle(unlocked);
      setUnlockMnemonic("");
      setVaultNotice("Vault unlocked locally. Keys stay in browser memory only.");
    } catch {
      setVaultNotice("Invalid recovery phrase or key mismatch.");
    } finally {
      setBusy(false);
    }
  }

  async function sealRecordToServer(event: FormEvent) {
    event.preventDefault();
    if (!session || !keySet || !bundle) return;
    setBusy(true);
    setVaultNotice("");
    try {
      const payload: DecryptedVaultRecord = {
        title: title.trim() || "Evidence Report",
        body: body.trim(),
        kind: draft ? "evidence-report" : "secret",
        savedAt: new Date().toISOString(),
      };
      const encrypted = await encryptVaultPayload(
        session.userId,
        keySet.keySetId,
        bundle,
        payload,
      );
      await vaultApi.createRecord(encrypted.envelopeBase64Url);
      const list = await vaultApi.listRecords();
      setRecords(list.records);
      setOpened((prev) => ({ ...prev, [encrypted.recordId]: payload }));
      setTitle("");
      setBody("");
      onClearDraft();
      setVaultNotice(
        `Sealed & ML-DSA-65 signed (${encrypted.envelopeBytes} bytes ciphertext stored on server).`,
      );
    } catch (err) {
      setVaultNotice(
        err instanceof VaultApiError ? err.message : "Could not seal record.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function openStoredRecord(recordId: string) {
    if (!bundle) return;
    setBusy(true);
    setVaultNotice("");
    try {
      const full = await vaultApi.getRecord(recordId);
      const decrypted = await decryptVaultPayload(full.envelope, bundle);
      setOpened((prev) => ({ ...prev, [recordId]: decrypted }));
    } catch {
      setVaultNotice("Signature verification or decryption failed.");
    } finally {
      setBusy(false);
    }
  }

  async function removeRecord(meta: VaultRecordMeta) {
    setBusy(true);
    setVaultNotice("");
    try {
      await vaultApi.deleteRecord(meta.recordId, meta.revision);
      setRecords((prev) => prev.filter((r) => r.recordId !== meta.recordId));
      setOpened((prev) => {
        const copy = { ...prev };
        delete copy[meta.recordId];
        return copy;
      });
      setVaultNotice("Encrypted record deleted.");
    } catch {
      setVaultNotice("Could not delete record.");
    } finally {
      setBusy(false);
    }
  }

  async function runPqcSandbox() {
    setSandboxBusy(true);
    setSandboxError("");
    try {
      const demoBundle = generateKeyBundle();
      const userId = crypto.randomUUID();
      const keySetId = crypto.randomUUID();
      const payload: DecryptedVaultRecord = {
        title: title.trim() || "Sample Phishing Evidence Report",
        body:
          body.trim() ||
          "AEGIS TRUST sealed report: Urgent KYC phishing SMS flagged at 84/100.",
        kind: "evidence-report",
        savedAt: new Date().toISOString(),
      };
      const encrypted = await encryptVaultPayload(
        userId,
        keySetId,
        demoBundle,
        payload,
      );
      const decrypted = await decryptVaultPayload(
        encrypted.envelopeBase64Url,
        demoBundle,
      );
      setSandboxResult({
        envelopePreview: encrypted.envelopeBase64Url.slice(0, 140),
        envelopeBytes: encrypted.envelopeBytes,
        kemCiphertextBytes: encrypted.kemCiphertextBytes,
        signatureBytes: encrypted.signatureBytes,
        fingerprintHex: encrypted.fingerprintHex,
        verifiedDecrypted: decrypted,
      });
    } catch {
      setSandboxError("Local PQC crypto test failed in this browser.");
    } finally {
      setSandboxBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <section className="relative overflow-hidden rounded-xl border border-aegis-border bg-aegis-panel p-6 md:p-8">
        <div className="gold-bar absolute left-0 top-0 h-full w-1.5" />
        <p className="font-mono text-xs uppercase tracking-[0.22em] text-aegis-gold">
          Signature Edge · Existing AEGIS VAULT
        </p>
        <h2 className="mt-2 text-3xl font-bold text-white">
          Post-Quantum <span className="text-aegis-gold">Evidence &amp; Secret Vault</span>
        </h2>
        <p className="mt-3 max-w-3xl text-sm leading-relaxed text-aegis-muted">
          Seal flagged scam evidence reports or sensitive notes completely client-side
          with NIST FIPS 203 (<code className="text-aegis-gold-soft">ML-KEM-768</code>),{" "}
          <code className="text-aegis-gold-soft">AES-256-GCM</code>,{" "}
          <code className="text-aegis-gold-soft">SHA3-256</code>, and FIPS 204 signatures (
          <code className="text-aegis-gold-soft">ML-DSA-65</code>). The backend stores
          only zero-knowledge ciphertext.
        </p>
        <div className="mt-4 flex flex-wrap gap-2 font-mono text-[11px]">
          <span
            className={`rounded-full border px-3 py-1 ${
              status?.databaseConnected
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-amber-500/35 bg-amber-500/10 text-amber-300"
            }`}
          >
            PostgreSQL Storage:{" "}
            {status?.databaseConnected ? "CONNECTED" : "OFFLINE (SANDBOX READY)"}
          </span>
          <span className="rounded-full border border-aegis-border bg-black/60 px-3 py-1 text-zinc-300">
            ML-KEM-768 · ML-DSA-65 · AES-256-GCM
          </span>
        </div>
      </section>

      {draft && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-aegis-gold/40 bg-aegis-gold/10 px-4 py-3 text-sm text-aegis-gold-soft">
          <span>
            Loaded Trust Briefing ready to seal: <strong>{draft.title}</strong>
          </span>
          <button
            type="button"
            onClick={onClearDraft}
            className="text-xs underline hover:text-white"
          >
            Clear draft
          </button>
        </div>
      )}

      {/* Tamper-proof signed .aegis proof card */}
      <ProofCardPanel proofSource={proofSource} />

      {/* Local Instant PQC Sandbox — works with zero DB setup for live pitch demos */}
      <section className="rounded-xl border border-aegis-gold/30 bg-aegis-panel p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-xl">
            <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
              Live Browser PQC Proof (No Database Required)
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-aegis-muted">
              Generates fresh ephemeral ML-KEM-768 + ML-DSA-65 keys right in this tab,
              encapsulates &amp; encrypts the report below with AES-256-GCM, signs the
              canonical CBOR envelope, then verifies the signature and decrypts it back.
            </p>
          </div>
          <button
            type="button"
            disabled={sandboxBusy}
            onClick={() => void runPqcSandbox()}
            className="gold-button rounded-lg px-5 py-2.5 text-xs font-bold uppercase tracking-wider transition disabled:opacity-50"
          >
            {sandboxBusy ? "Sealing…" : "Run PQC Seal & Verify Demo"}
          </button>
        </div>

        {sandboxError && (
          <p className="mt-4 text-sm text-red-300">{sandboxError}</p>
        )}

        {sandboxResult && (
          <div className="mt-5 grid gap-4 md:grid-cols-2">
            <div className="rounded-lg border border-aegis-border bg-black/70 p-4 font-mono text-[11px]">
              <p className="text-aegis-gold">SERVER SEES (CIPHERTEXT ENVELOPE)</p>
              <p className="mt-2 break-all text-zinc-400">
                {sandboxResult.envelopePreview}…
              </p>
              <div className="mt-3 grid grid-cols-2 gap-1 text-zinc-300">
                <span>Envelope: {sandboxResult.envelopeBytes} B</span>
                <span>KEM ct: {sandboxResult.kemCiphertextBytes} B</span>
                <span>ML-DSA sig: {sandboxResult.signatureBytes} B</span>
                <span className="text-emerald-300">Signature: VERIFIED ✓</span>
              </div>
              <p className="mt-2 truncate text-[10px] text-zinc-500">
                SHA3-256 Fingerprint: {sandboxResult.fingerprintHex}
              </p>
            </div>
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4 text-xs">
              <p className="font-mono text-[11px] text-emerald-300">
                BROWSER DECRYPTED (AFTER SIGNATURE CHECK)
              </p>
              <p className="mt-2 font-semibold text-white">
                {sandboxResult.verifiedDecrypted.title}
              </p>
              <pre className="mt-2 max-h-36 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-zinc-300">
                {sandboxResult.verifiedDecrypted.body}
              </pre>
            </div>
          </div>
        )}
      </section>

      {/* Account Auth & Persistent PostgreSQL PQC Vault */}
      <div className="grid gap-6 lg:grid-cols-2">
        <AuthPanel onSessionChange={handleSessionChange} />

        <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
          <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
            Persistent Encrypted Vault
          </h2>
          {vaultNotice && (
            <p
              role="status"
              className="mt-3 rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 px-3 py-2 text-xs text-aegis-gold-soft"
            >
              {vaultNotice}
            </p>
          )}

          {!session && (
            <p className="mt-4 text-sm text-aegis-muted">
              Sign in (requires PostgreSQL) to register a permanent PQC keyset and store
              signed evidence reports across sessions.
            </p>
          )}

          {session && session.state === "registered" && !pendingSetup && (
            <div className="mt-4 space-y-3">
              <p className="text-sm text-zinc-300">
                Generate your post-quantum identity keys (ML-KEM-768 + ML-DSA-65) and a
                24-word BIP-39 recovery phrase.
              </p>
              <button
                type="button"
                disabled={busy}
                onClick={() => void startKeySetup()}
                className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase tracking-wider"
              >
                Generate PQC Keys
              </button>
            </div>
          )}

          {pendingSetup && (
            <form
              onSubmit={(event) => void confirmAndRegisterKeys(event)}
              className="mt-4 space-y-4"
            >
              <p className="text-xs text-aegis-gold-soft">
                Save this 24-word recovery phrase offline (never sent to the server):
              </p>
              <div className="rounded-lg border border-aegis-gold/30 bg-black p-3 font-mono text-xs leading-6 text-white">
                {pendingSetup.mnemonic}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="text-xs text-zinc-300">
                  Word #{pendingSetup.checkIndexes[0] + 1}
                  <input
                    required
                    value={wordA}
                    onChange={(e) => setWordA(e.target.value)}
                    className="mt-1 w-full rounded border border-aegis-border bg-black px-2.5 py-2 text-xs text-white"
                  />
                </label>
                <label className="text-xs text-zinc-300">
                  Word #{pendingSetup.checkIndexes[1] + 1}
                  <input
                    required
                    value={wordB}
                    onChange={(e) => setWordB(e.target.value)}
                    className="mt-1 w-full rounded border border-aegis-border bg-black px-2.5 py-2 text-xs text-white"
                  />
                </label>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase"
              >
                Confirm &amp; Register Keyset
              </button>
            </form>
          )}

          {session && session.state === "key-setup-complete" && !bundle && (
            <form
              onSubmit={(event) => void unlockVault(event)}
              className="mt-4 space-y-3"
            >
              <p className="text-xs text-zinc-300">
                Enter your 24-word recovery phrase to unwrap your keys locally in memory:
              </p>
              <textarea
                rows={3}
                required
                value={unlockMnemonic}
                onChange={(e) => setUnlockMnemonic(e.target.value)}
                placeholder="word1 word2 ... word24"
                className="w-full rounded-lg border border-aegis-border bg-black p-2.5 font-mono text-xs text-white"
              />
              <button
                type="submit"
                disabled={busy}
                className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase"
              >
                Unlock Vault Locally
              </button>
            </form>
          )}

          {session && bundle && (
            <div className="mt-4 space-y-5">
              <form
                onSubmit={(event) => void sealRecordToServer(event)}
                className="space-y-3"
              >
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Report title"
                  required
                  className="w-full rounded-lg border border-aegis-border bg-black px-3 py-2 text-xs text-white"
                />
                <textarea
                  rows={4}
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  placeholder="Trust briefing or secret note to encrypt & sign..."
                  required
                  className="w-full rounded-lg border border-aegis-border bg-black px-3 py-2 font-mono text-xs text-white"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase"
                >
                  Encrypt, Sign &amp; Store
                </button>
              </form>

              <div className="space-y-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  Stored Records ({records.length})
                </p>
                {records.map((rec) => {
                  const dec = opened[rec.recordId];
                  return (
                    <div
                      key={rec.recordId}
                      className="rounded-lg border border-aegis-border bg-black/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-zinc-300">
                          {dec ? dec.title : `${rec.recordId.slice(0, 8)}… (sealed)`}
                        </span>
                        <div className="flex gap-2">
                          {!dec && (
                            <button
                              type="button"
                              onClick={() => void openStoredRecord(rec.recordId)}
                              className="text-aegis-gold hover:underline"
                            >
                              Verify &amp; Open
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void removeRecord(rec)}
                            className="text-red-400 hover:underline"
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                      {dec && (
                        <pre className="mt-2 max-h-36 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-zinc-300">
                          {dec.body}
                        </pre>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
