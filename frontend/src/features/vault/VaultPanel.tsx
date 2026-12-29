import { useCallback, useEffect, useState, type FormEvent } from "react";
import { CheckCircleIcon, LockIcon } from "../../components/Icons";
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
  const [opened, setOpened] = useState<Record<string, DecryptedVaultRecord>>(
    {},
  );
  const [vaultNotice, setVaultNotice] = useState("");
  const [busy, setBusy] = useState(false);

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
  const [unlockMnemonic, setUnlockMnemonic] = useState("");

  const [title, setTitle] = useState(draft?.title ?? "");
  const [body, setBody] = useState(draft?.body ?? "");

  const [sandboxBusy, setSandboxBusy] = useState(false);
  const [sandboxResult, setSandboxResult] = useState<SandboxResult | null>(
    null,
  );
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
        `Confirmation words did not match #${idxA + 1} and #${idxB + 1}.`,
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
        "Keyset registered (ML-KEM-768 + ML-DSA-65). Vault unlocked in memory.",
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
      setVaultNotice("Vault unlocked in browser memory.");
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
        title: title.trim() || "Evidence report",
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
        `Stored signed ciphertext (${encrypted.envelopeBytes} bytes).`,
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
        title: title.trim() || "PQC verification record",
        body:
          body.trim() ||
          "Client-side ML-KEM-768 + AES-256-GCM encrypted and ML-DSA-65 signed record.",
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
      setSandboxError("Local PQC test failed in this browser.");
    } finally {
      setSandboxBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <header className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div className="max-w-2xl space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
            Post-quantum evidence vault
          </h1>
          <p className="text-sm leading-relaxed text-aegis-secondary">
            Encrypt reports and notes client-side with{" "}
            <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
              ML-KEM-768
            </code>
            ,{" "}
            <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
              AES-256-GCM
            </code>
            , and{" "}
            <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
              ML-DSA-65
            </code>{" "}
            signatures.
          </p>
        </div>

        <span className="ui-pill">
          <span
            className={`h-2 w-2 rounded-full ${
              status?.databaseConnected ? "bg-emerald-400" : "bg-amber-400"
            }`}
          />
          <span className="text-aegis-secondary">
            {status?.databaseConnected
              ? "PostgreSQL connected"
              : "Database offline (local mode)"}
          </span>
        </span>
      </header>

      {draft && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 px-4 py-3 text-sm text-aegis-gold-soft">
          <span>
            Loaded report ready to encrypt: <strong>{draft.title}</strong>
          </span>
          <button
            type="button"
            onClick={onClearDraft}
            className="text-xs underline hover:text-aegis-text"
          >
            Clear
          </button>
        </div>
      )}

      <ProofCardPanel proofSource={proofSource} />

      <section className="ui-panel p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-xl space-y-1">
            <h2 className="text-base font-semibold text-aegis-text">
              Local round-trip encryption check
            </h2>
            <p className="text-xs leading-relaxed text-aegis-secondary">
              Generates ephemeral ML-KEM-768 and ML-DSA-65 keys in memory,
              encrypts and signs a record envelope, verifies the signature, and
              decrypts it back — no database required.
            </p>
          </div>
          <button
            type="button"
            disabled={sandboxBusy}
            onClick={() => void runPqcSandbox()}
            className="ui-btn-secondary"
          >
            <LockIcon width={14} height={14} />
            {sandboxBusy ? "Running…" : "Run PQC round-trip"}
          </button>
        </div>

        {sandboxError && (
          <p className="mt-4 text-sm text-red-700 dark:text-red-300">{sandboxError}</p>
        )}

        {sandboxResult && (
          <div className="mt-5 grid gap-6 border-t border-aegis-border pt-5 md:grid-cols-2">
            <div className="space-y-2">
              <p className="text-xs font-medium text-aegis-muted">
                Ciphertext stored on server
              </p>
              <p className="break-all font-mono text-xs leading-relaxed text-aegis-secondary">
                {sandboxResult.envelopePreview}…
              </p>
              <dl className="tabular grid grid-cols-2 gap-2 pt-2 text-xs">
                <div>
                  <dt className="text-aegis-muted">Envelope</dt>
                  <dd className="font-mono text-aegis-text">
                    {sandboxResult.envelopeBytes} B
                  </dd>
                </div>
                <div>
                  <dt className="text-aegis-muted">KEM ciphertext</dt>
                  <dd className="font-mono text-aegis-text">
                    {sandboxResult.kemCiphertextBytes} B
                  </dd>
                </div>
                <div>
                  <dt className="text-aegis-muted">ML-DSA signature</dt>
                  <dd className="font-mono text-aegis-text">
                    {sandboxResult.signatureBytes} B
                  </dd>
                </div>
                <div>
                  <dt className="text-aegis-muted">Status</dt>
                  <dd className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-300">
                    <CheckCircleIcon width={13} height={13} />
                    Verified
                  </dd>
                </div>
              </dl>
              <p className="truncate font-mono text-[11px] text-aegis-muted">
                SHA3-256: {sandboxResult.fingerprintHex}
              </p>
            </div>

            <div className="space-y-2 border-t border-aegis-border pt-4 md:border-l md:border-t-0 md:pl-6 md:pt-0">
              <p className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
                Decrypted in browser after signature check
              </p>
              <p className="text-sm font-medium text-aegis-text">
                {sandboxResult.verifiedDecrypted.title}
              </p>
              <pre className="max-h-36 overflow-auto whitespace-pre-wrap rounded-md border border-aegis-border bg-aegis-well p-3 font-mono text-xs text-aegis-secondary">
                {sandboxResult.verifiedDecrypted.body}
              </pre>
            </div>
          </div>
        )}
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <AuthPanel onSessionChange={handleSessionChange} />

        <section className="ui-panel p-6">
          <h2 className="text-base font-semibold text-aegis-text">
            Persistent encrypted vault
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
            <p className="mt-3 text-sm leading-relaxed text-aegis-secondary">
              Sign in (requires PostgreSQL) to register a persistent PQC keyset
              and save encrypted records across sessions.
            </p>
          )}

          {session && session.state === "registered" && !pendingSetup && (
            <div className="mt-4 space-y-3">
              <p className="text-sm text-aegis-secondary">
                Generate your post-quantum identity keys and a 24-word BIP-39
                recovery phrase.
              </p>
              <button
                type="button"
                disabled={busy}
                onClick={() => void startKeySetup()}
                className="ui-btn-primary"
              >
                Generate keys
              </button>
            </div>
          )}

          {pendingSetup && (
            <form
              onSubmit={(event) => void confirmAndRegisterKeys(event)}
              className="mt-4 space-y-4"
            >
              <p className="text-xs text-aegis-gold-soft">
                Save this 24-word recovery phrase offline (never sent to the
                server):
              </p>
              <div className="rounded-lg border border-aegis-border-strong bg-aegis-well p-3 font-mono text-xs leading-6 text-aegis-text">
                {pendingSetup.mnemonic}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="word-a" className="ui-label">
                    Word #{pendingSetup.checkIndexes[0] + 1}
                  </label>
                  <input
                    id="word-a"
                    required
                    value={wordA}
                    onChange={(e) => setWordA(e.target.value)}
                    className="ui-input px-2.5 py-2 text-xs"
                  />
                </div>
                <div>
                  <label htmlFor="word-b" className="ui-label">
                    Word #{pendingSetup.checkIndexes[1] + 1}
                  </label>
                  <input
                    id="word-b"
                    required
                    value={wordB}
                    onChange={(e) => setWordB(e.target.value)}
                    className="ui-input px-2.5 py-2 text-xs"
                  />
                </div>
              </div>
              <button type="submit" disabled={busy} className="ui-btn-primary">
                Confirm &amp; register keyset
              </button>
            </form>
          )}

          {session && session.state === "key-setup-complete" && !bundle && (
            <form
              onSubmit={(event) => void unlockVault(event)}
              className="mt-4 space-y-3"
            >
              <label htmlFor="unlock-phrase" className="ui-label">
                24-word recovery phrase
              </label>
              <textarea
                id="unlock-phrase"
                rows={3}
                required
                value={unlockMnemonic}
                onChange={(e) => setUnlockMnemonic(e.target.value)}
                placeholder="word1 word2 … word24"
                className="ui-input px-3 py-2 font-mono text-xs"
              />
              <button type="submit" disabled={busy} className="ui-btn-primary">
                Unlock vault
              </button>
            </form>
          )}

          {session && bundle && (
            <div className="mt-4 space-y-5">
              <form
                onSubmit={(event) => void sealRecordToServer(event)}
                className="space-y-3"
              >
                <div>
                  <label htmlFor="vault-title" className="ui-label">
                    Title
                  </label>
                  <input
                    id="vault-title"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Report or note title"
                    required
                    className="ui-input px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label htmlFor="vault-body" className="ui-label">
                    Content
                  </label>
                  <textarea
                    id="vault-body"
                    rows={4}
                    value={body}
                    onChange={(e) => setBody(e.target.value)}
                    placeholder="Encrypted client-side before upload…"
                    required
                    className="ui-input px-3 py-2 font-mono text-xs"
                  />
                </div>
                <button type="submit" disabled={busy} className="ui-btn-primary">
                  Encrypt, sign &amp; store
                </button>
              </form>

              <div className="divide-y divide-aegis-border border-t border-aegis-border">
                <p className="py-2 text-xs font-medium text-aegis-muted">
                  Stored records ({records.length})
                </p>
                {records.map((rec) => {
                  const dec = opened[rec.recordId];
                  return (
                    <div key={rec.recordId} className="space-y-2 py-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-aegis-text">
                          {dec
                            ? dec.title
                            : `${rec.recordId.slice(0, 8)}… (encrypted)`}
                        </span>
                        <div className="flex gap-3">
                          {!dec && (
                            <button
                              type="button"
                              onClick={() =>
                                void openStoredRecord(rec.recordId)
                              }
                              className="text-aegis-gold-soft hover:underline"
                            >
                              Verify &amp; open
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void removeRecord(rec)}
                            className="text-red-700 dark:text-red-300 hover:underline"
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                      {dec && (
                        <pre className="max-h-36 overflow-auto whitespace-pre-wrap rounded border border-aegis-border bg-aegis-well p-2.5 font-mono text-xs text-aegis-secondary">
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
