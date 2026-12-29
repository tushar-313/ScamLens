import { useEffect, useState } from "react";
import { ShieldIcon } from "./components/Icons";
import ArchitectureView from "./features/architecture/ArchitectureView";
import CommunityLookupPanel from "./features/trust/CommunityLookupPanel";
import TrustAssistant from "./features/trust/TrustAssistant";
import VaultPanel from "./features/vault/VaultPanel";
import {
  trustApi,
  type TrustAnalysisResult,
  type TrustStatus,
} from "./services/trust";

type Tab = "trust" | "community" | "vault" | "architecture";

export interface VaultDraft {
  title: string;
  body: string;
}

const NAV_ITEMS: Array<{ id: Tab; label: string }> = [
  { id: "trust", label: "Scanner" },
  { id: "community", label: "Community Lookup" },
  { id: "vault", label: "PQC Vault" },
  { id: "architecture", label: "Architecture" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("trust");
  const [status, setStatus] = useState<TrustStatus | null>(null);
  const [vaultDraft, setVaultDraft] = useState<VaultDraft | null>(null);
  const [proofSource, setProofSource] = useState<TrustAnalysisResult | null>(
    null,
  );

  useEffect(() => {
    void trustApi
      .status()
      .then(setStatus)
      .catch(() => setStatus(null));
  }, []);

  function handleSealToVault(draft: VaultDraft) {
    setVaultDraft(draft);
    setTab("vault");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function handleExportProof(result: TrustAnalysisResult) {
    setProofSource(result);
    setTab("vault");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  const engineOnline = Boolean(status?.aiEngine.reachable);

  return (
    <div className="flex min-h-screen flex-col bg-aegis-bg text-aegis-text">
      <header className="sticky top-0 z-20 border-b border-aegis-border bg-aegis-bg/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3">
          <button
            type="button"
            onClick={() => setTab("trust")}
            className="flex items-center gap-2.5 rounded-md py-0.5 text-left"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-aegis-gold/35 bg-aegis-gold/10 text-aegis-gold">
              <ShieldIcon width={17} height={17} />
            </span>
            <span className="text-[15px] font-semibold tracking-tight text-white">
              Aegis Trust
            </span>
          </button>

          <nav
            aria-label="Primary"
            className="flex flex-wrap items-center gap-1"
          >
            {NAV_ITEMS.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => setTab(item.id)}
                  className={`rounded-md px-3 py-1.5 text-[13px] font-medium transition ${
                    active
                      ? "bg-aegis-gold/12 text-aegis-gold-soft"
                      : "text-aegis-secondary hover:bg-white/[0.04] hover:text-white"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="hidden items-center gap-2 sm:flex">
            <span
              className={`h-2 w-2 rounded-full ${
                engineOnline ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
            <span className="text-xs text-aegis-muted">
              {engineOnline ? "Engine online" : "Engine offline"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-5 py-8 md:py-10">
        {tab === "trust" && (
          <TrustAssistant
            status={status}
            onSealToVault={handleSealToVault}
            onExportProof={handleExportProof}
          />
        )}
        {tab === "community" && <CommunityLookupPanel />}
        {tab === "vault" && (
          <VaultPanel
            draft={vaultDraft}
            proofSource={proofSource}
            onClearDraft={() => setVaultDraft(null)}
            status={status}
          />
        )}
        {tab === "architecture" && <ArchitectureView />}
      </main>

      <footer className="border-t border-aegis-border">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-5 py-5 text-xs text-aegis-muted">
          <span>Aegis Trust — Explainable scam &amp; media inspection</span>
          <span className="font-mono text-[11px]">
            ML-KEM-768 · ML-DSA-65 · AES-256-GCM
          </span>
        </div>
      </footer>
    </div>
  );
}
