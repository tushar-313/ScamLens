import { useEffect, useState, type MouseEvent } from "react";
import { flushSync } from "react-dom";
import { MoonIcon, ShieldIcon, SunIcon } from "./components/Icons";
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
type Theme = "light" | "dark";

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

type ViewTransitionDoc = Document & {
  startViewTransition?: (update: () => void) => {
    ready: Promise<void>;
  };
};

function readInitialTheme(): Theme {
  try {
    return localStorage.getItem("aegis-theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

export default function App() {
  const [tab, setTab] = useState<Tab>("trust");
  const [theme, setTheme] = useState<Theme>(readInitialTheme);
  const [status, setStatus] = useState<TrustStatus | null>(null);
  const [vaultDraft, setVaultDraft] = useState<VaultDraft | null>(null);
  const [proofSource, setProofSource] = useState<TrustAnalysisResult | null>(
    null,
  );

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("aegis-theme", theme);
    } catch {
      // Ignore storage errors in private browsing.
    }
  }, [theme]);

  useEffect(() => {
    void trustApi
      .status()
      .then(setStatus)
      .catch(() => setStatus(null));
  }, []);

  function toggleTheme(event: MouseEvent<HTMLButtonElement>) {
    const next: Theme = theme === "light" ? "dark" : "light";
    const doc = document as ViewTransitionDoc;
    const prefersReduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;

    if (!doc.startViewTransition || prefersReduced) {
      setTheme(next);
      return;
    }

    // Expand cleanly from the top-right toggle position toward bottom-left.
    const rect = event.currentTarget.getBoundingClientRect();
    const x = Math.round(rect.left + rect.width / 2);
    const y = Math.round(rect.top + rect.height / 2);
    const maxRadius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y),
    );

    const transition = doc.startViewTransition(() => {
      flushSync(() => {
        document.documentElement.setAttribute("data-theme", next);
        setTheme(next);
      });
    });

    void transition.ready.then(() => {
      document.documentElement.animate(
        {
          clipPath: [
            `circle(0px at ${x}px ${y}px)`,
            `circle(${maxRadius}px at ${x}px ${y}px)`,
          ],
        },
        {
          duration: 620,
          easing: "cubic-bezier(0.22, 1, 0.36, 1)",
          pseudoElement: "::view-transition-new(root)",
        },
      );
    });
  }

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
      <header
        className="sticky top-0 z-20 border-b border-aegis-border backdrop-blur-sm"
        style={{ backgroundColor: "var(--aegis-header-bg)" }}
      >
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3">
          <button
            type="button"
            onClick={() => setTab("trust")}
            className="flex items-center gap-2.5 rounded-md py-0.5 text-left"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-aegis-gold/30 bg-[var(--aegis-gold-tint)] text-aegis-gold">
              <ShieldIcon width={17} height={17} />
            </span>
            <span className="text-[15px] font-semibold tracking-tight text-aegis-text">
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
                      ? "bg-[var(--aegis-gold-tint)] text-aegis-gold-soft"
                      : "text-aegis-secondary hover:bg-aegis-panel-2 hover:text-aegis-text"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-3">
            <div className="hidden items-center gap-2 sm:flex">
              <span
                className={`h-2 w-2 rounded-full ${
                  engineOnline ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              <span className="text-xs text-aegis-muted">
                {engineOnline ? "Engine online" : "Engine offline"}
              </span>
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={
                theme === "light"
                  ? "Switch to dark mode"
                  : "Switch to light mode"
              }
              title={
                theme === "light"
                  ? "Switch to dark mode"
                  : "Switch to light mode"
              }
              className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg border border-aegis-border bg-aegis-panel-2 text-aegis-text transition hover:border-aegis-muted"
            >
              {theme === "light" ? (
                <MoonIcon width={15} height={15} />
              ) : (
                <SunIcon width={15} height={15} />
              )}
            </button>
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
