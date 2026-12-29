import { useEffect, useState } from "react";
import ArchitectureView from "./features/architecture/ArchitectureView";
import CommunityLookupPanel from "./features/trust/CommunityLookupPanel";
import TrustAssistant from "./features/trust/TrustAssistant";
import VaultPanel from "./features/vault/VaultPanel";
import { trustApi, type TrustAnalysisResult, type TrustStatus } from "./services/trust";

type Tab = "trust" | "community" | "vault" | "architecture";

export interface VaultDraft {
  title: string;
  body: string;
}

export default function App() {
  const [tab, setTab] = useState<Tab>("trust");
  const [status, setStatus] = useState<TrustStatus | null>(null);
  const [vaultDraft, setVaultDraft] = useState<VaultDraft | null>(null);
  const [proofSource, setProofSource] = useState<TrustAnalysisResult | null>(null);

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

  return (
    <div className="min-h-screen text-zinc-100">
      <header className="sticky top-0 z-20 border-b border-aegis-border bg-black/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-4">
          <button
            type="button"
            onClick={() => setTab("trust")}
            className="flex items-center gap-3 text-left"
          >
            <span className="gold-bar h-8 w-1.5 rounded-sm" />
            <div>
              <p className="text-lg font-bold tracking-[0.14em] text-aegis-gold">
                AEGIS TRUST
              </p>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-zinc-400">
                Anti-Scam Co-Pilot &amp; PQC Vault
              </p>
            </div>
          </button>

          <nav className="flex flex-wrap items-center gap-1.5 rounded-lg border border-aegis-border bg-aegis-panel p-1">
            {[
              { id: "trust" as const, label: "Trust Assistant" },
              { id: "community" as const, label: "Community Ledger" },
              { id: "vault" as const, label: "PQC Vault · Edge" },
              { id: "architecture" as const, label: "Architecture" },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`rounded-md px-3.5 py-1.5 text-xs font-semibold tracking-wide transition ${
                  tab === item.id
                    ? "bg-aegis-gold text-black"
                    : "text-zinc-300 hover:bg-white/5 hover:text-white"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <p className="hidden font-mono text-[10px] uppercase tracking-[0.18em] text-zinc-500 lg:block">
            Team Apex! · CodeSolstice &apos;26
          </p>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-5 py-8">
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

      <footer className="mt-12 border-t border-aegis-border py-6 text-center font-mono text-[11px] text-zinc-500">
        AEGIS TRUST · NSUT Delhi · Team Apex! (Aditya Singh &amp; Tushar Agarwal) ·
        Top-5 Scam Co-Pilot + ML-KEM-768 / ML-DSA-65
      </footer>
    </div>
  );
}
