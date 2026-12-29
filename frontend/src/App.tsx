import { useEffect, useState, type MouseEvent } from "react";
import { flushSync } from "react-dom";
import { MoonIcon, SunIcon } from "./components/Icons";
import ArchitectureView from "./features/architecture/ArchitectureView";
import LandingPage from "./features/landing/LandingPage";
import CommunityLookupPanel from "./features/trust/CommunityLookupPanel";
import TrustAssistant from "./features/trust/TrustAssistant";
import VaultPanel from "./features/vault/VaultPanel";
import {
  trustApi,
  type TrustAnalysisResult,
  type TrustStatus,
} from "./services/trust";

type View = "landing" | "trust" | "community" | "vault" | "architecture";
type WorkspaceTab = Exclude<View, "landing">;
type Theme = "light" | "dark";

export interface VaultDraft {
  title: string;
  body: string;
}

const NAV_ITEMS: Array<{ id: WorkspaceTab; label: string }> = [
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
  const [view, setView] = useState<View>("landing");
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

    // Expand diagonally from the top-right toggle position toward bottom-left.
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

  function openWorkspace(tab: WorkspaceTab = "trust") {
    setView(tab);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function handleSealToVault(draft: VaultDraft) {
    setVaultDraft(draft);
    openWorkspace("vault");
  }

  function handleExportProof(result: TrustAnalysisResult) {
    setProofSource(result);
    openWorkspace("vault");
  }

  const isLanding = view === "landing";
  const engineOnline = Boolean(status?.aiEngine.reachable);

  return (
    <div className="flex min-h-screen flex-col bg-aegis-bg text-aegis-text">
      <header
        className="sticky top-0 z-20 border-b border-aegis-border backdrop-blur-sm"
        style={{ backgroundColor: "var(--aegis-header-bg)" }}
      >
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <button
            type="button"
            onClick={() => {
              setView("landing");
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            className="flex cursor-pointer items-baseline gap-2 rounded-md py-0.5 text-left"
          >
            <span className="text-[17px] font-bold tracking-tight text-aegis-text">
              Aegis
            </span>
            <span className="font-mono text-[10px] font-medium uppercase tracking-[0.18em] text-aegis-muted">
              Trust
            </span>
          </button>

          {!isLanding && (
            <nav
              aria-label="Primary"
              className="flex flex-wrap items-center gap-1"
            >
              {NAV_ITEMS.map((item) => {
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => setView(item.id)}
                    className={`cursor-pointer rounded-md px-3 py-1.5 text-[13px] font-medium transition ${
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
          )}

          <div className="flex items-center gap-3">
            {!isLanding && (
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
            )}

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

            {isLanding && (
              <button
                type="button"
                onClick={() => openWorkspace("trust")}
                className="ui-btn-ink py-2 text-[13px]"
              >
                Open workspace
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        {isLanding ? (
          <LandingPage status={status} onOpenWorkspace={openWorkspace} />
        ) : (
          <div className="mx-auto w-full max-w-6xl px-5 py-8 md:py-10">
            {view === "trust" && (
              <TrustAssistant
                status={status}
                onSealToVault={handleSealToVault}
                onExportProof={handleExportProof}
              />
            )}
            {view === "community" && <CommunityLookupPanel />}
            {view === "vault" && (
              <VaultPanel
                draft={vaultDraft}
                proofSource={proofSource}
                onClearDraft={() => setVaultDraft(null)}
                status={status}
              />
            )}
            {view === "architecture" && <ArchitectureView />}
          </div>
        )}
      </main>

      <footer
        className="border-t"
        style={{
          backgroundColor: "var(--aegis-footer-bg)",
          borderColor: "var(--aegis-footer-border)",
          color: "var(--aegis-footer-text)",
        }}
      >
        <div className="mx-auto max-w-6xl px-5 py-14">
          <div className="grid gap-10 md:grid-cols-12">
            <div className="space-y-3 md:col-span-5">
              <button
                type="button"
                onClick={() => {
                  setView("landing");
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }}
                className="flex cursor-pointer items-baseline gap-2 text-left"
              >
                <span className="text-base font-bold tracking-tight text-[#f4f4f5]">
                  Aegis
                </span>
                <span className="font-mono text-[10px] font-medium uppercase tracking-[0.18em] text-[#e8c15a]">
                  Trust
                </span>
              </button>
              <p className="max-w-sm text-sm leading-relaxed text-[#b4b4be]">
                Explainable scam, URL, QR, and media inspection backed by
                client-side post-quantum cryptography.
              </p>
            </div>

            <div className="space-y-3 md:col-span-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-[#f4f4f5]">
                Product
              </p>
              <ul className="space-y-2 text-sm">
                {NAV_ITEMS.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => openWorkspace(item.id)}
                      className="cursor-pointer text-[#b4b4be] transition hover:text-[#e8c15a]"
                    >
                      {item.label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-3 md:col-span-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-[#f4f4f5]">
                Resources
              </p>
              <ul className="space-y-2 text-sm">
                <li>
                  <a
                    href="https://github.com/tushar-313/aegis_vault"
                    target="_blank"
                    rel="noreferrer"
                    className="text-[#b4b4be] transition hover:text-[#e8c15a]"
                  >
                    GitHub Repository
                  </a>
                </li>
                <li>
                  <a
                    href="https://github.com/tushar-313/aegis_vault/issues"
                    target="_blank"
                    rel="noreferrer"
                    className="text-[#b4b4be] transition hover:text-[#e8c15a]"
                  >
                    Report an Issue
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div
            className="mt-10 flex flex-col justify-between gap-3 border-t pt-6 text-xs text-[#8a8a96] sm:flex-row sm:items-center"
            style={{ borderColor: "var(--aegis-footer-border)" }}
          >
            <span>© 2026 Aegis Trust. All rights reserved.</span>
            <span>
              Advisory risk signals only — verify high-stakes requests
              independently.
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
