import { ArrowRightIcon } from "../../components/Icons";
import type { TrustStatus } from "../../services/trust";

interface Props {
  status: TrustStatus | null;
  onOpenWorkspace: (tab?: "trust" | "community" | "vault" | "architecture") => void;
}

const PILLARS = [
  {
    title: "Explainable Evidence",
    description:
      "Replaces blunt Safe/Unsafe stamps with highlighted phrases, observed signals, unverified cues, and a calibrated uncertainty interval.",
    action: "Open scanner",
    tab: "trust" as const,
  },
  {
    title: "Multi-Channel Coverage",
    description:
      "Covers phishing, crypto fraud, fake stores, job/task scams, and BEC across text, URL anatomy, local QR/UPI decoding, screenshots, and a Chrome extension.",
    action: "Check community lookup",
    tab: "community" as const,
  },
  {
    title: "Post-Quantum Proof",
    description:
      "Encrypts and signs flagged reports in the browser with ML-KEM-768, AES-256-GCM, and ML-DSA-65 so integrity can be verified offline.",
    action: "Open PQC vault",
    tab: "vault" as const,
  },
];

export default function LandingPage({ status, onOpenWorkspace }: Props) {
  const engineOnline = Boolean(status?.aiEngine.reachable);
  const elaReady = Boolean(status?.aiEngine.forensicsEnabled);
  const dbConnected = Boolean(status?.databaseConnected);

  return (
    <div className="bg-aegis-bg text-aegis-text">
      {/* Split editorial hero */}
      <section className="mx-auto max-w-6xl px-5 pb-20 pt-16 md:pb-28 md:pt-24">
        <div className="grid items-center gap-12 lg:grid-cols-12 lg:gap-14">
          {/* Left column */}
          <div className="lg:col-span-7">
            <div className="inline-flex items-center gap-2 rounded-full border border-aegis-border bg-aegis-panel-2 px-3.5 py-1.5 text-xs font-medium text-aegis-secondary">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  engineOnline ? "bg-emerald-500" : "bg-aegis-muted"
                }`}
              />
              <span>Anti-Scam Co-Pilot · Post-Quantum Evidence Vault</span>
            </div>

            <h1 className="mt-7 text-[clamp(2.5rem,5.2vw,4rem)] font-bold leading-[1.06] tracking-[-0.035em] text-aegis-text">
              From a Suspicious
              <br />
              Link to Verified,
              <br />
              Tamper-Proof Report
            </h1>

            <p className="mt-6 max-w-xl text-base leading-[1.65] text-aegis-secondary">
              Inspect phishing messages, crypto fraud, fake stores, job scams,
              and BEC with inline highlights, calibrated uncertainty bounds, and
              local QR decoding — backed by client-side ML-KEM-768 and ML-DSA-65
              verification before anything leaves your browser.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => onOpenWorkspace("trust")}
                className="ui-btn-ink"
              >
                Open workspace
                <ArrowRightIcon width={15} height={15} />
              </button>
              <button
                type="button"
                onClick={() => onOpenWorkspace("vault")}
                className="text-sm font-medium text-aegis-secondary underline decoration-aegis-border-strong underline-offset-4 transition hover:text-aegis-text hover:decoration-aegis-text"
              >
                Verify a proof card
              </button>
            </div>

            {/* Clean horizontal metric strip */}
            <div className="mt-12 grid max-w-lg grid-cols-3 gap-6 border-t border-aegis-border pt-7">
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  5 Types
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Global scam patterns
                </p>
              </div>
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  FIPS 203/204
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Client-side PQC crypto
                </p>
              </div>
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  Local-first
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Zero blind URL fetches
                </p>
              </div>
            </div>
          </div>

          {/* Right column — live system status card */}
          <div className="lg:col-span-5">
            <div className="landing-card p-6 md:p-7">
              <div className="flex items-center justify-between gap-3 pb-4">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] font-semibold tracking-wider text-aegis-text">
                    GATEWAY
                  </span>
                  <span className="rounded border border-aegis-border bg-aegis-panel-2 px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider text-aegis-secondary">
                    {engineOnline ? "ONLINE" : "READY"}
                  </span>
                </div>
                <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-aegis-muted">
                  Defensive Mode
                </span>
              </div>

              <div className="border-t border-aegis-border py-5">
                <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-aegis-muted">
                  Active Pipeline
                </p>
                <p className="mt-2 text-[15px] font-semibold leading-snug text-aegis-text">
                  Explainable scam, URL anatomy, QR/UPI &amp; image inspection
                  with offline cryptographic verification
                </p>

                <div className="mt-5 grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                    <p className="text-[11px] text-aegis-muted">
                      URL Inspector
                    </p>
                    <p className="mt-1 font-mono text-xs font-semibold text-aegis-text">
                      Defanged (no egress)
                    </p>
                  </div>
                  <div className="rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                    <p className="text-[11px] text-aegis-muted">
                      Media Forensics
                    </p>
                    <p className="mt-1 font-mono text-xs font-semibold text-aegis-text">
                      {elaReady ? "ELA + EXIF ready" : "Header + EXIF ready"}
                    </p>
                  </div>
                </div>

                <div className="mt-3 rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-aegis-text">
                      Vault · Signed Proof Envelope
                    </p>
                    <span className="rounded border border-aegis-border bg-aegis-panel px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-aegis-muted">
                      Client-Side
                    </span>
                  </div>
                  <p className="mt-1.5 font-mono text-[11px] text-aegis-muted">
                    ml_kem768 + aes_256_gcm + sha3_256 + ml_dsa65
                  </p>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 border-t border-aegis-border pt-4 font-mono text-[11px] text-aegis-muted">
                <span>
                  Storage:{" "}
                  {dbConnected ? "PostgreSQL ciphertext" : "Stateless + local"}
                </span>
                <span>Extension: MV3</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Foundational Pillars */}
      <section className="border-t border-aegis-border">
        <div className="mx-auto max-w-6xl px-5 py-20">
          <div className="max-w-xl">
            <h2 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
              Foundational pillars
            </h2>
            <p className="mt-2.5 text-sm leading-relaxed text-aegis-secondary">
              Built so users see why content was flagged, what remains
              uncertain, and how to preserve tamper-evident proof.
            </p>
          </div>

          <div className="mt-12 grid gap-10 border-t border-aegis-border pt-10 md:grid-cols-3">
            {PILLARS.map((pillar) => (
              <div key={pillar.title} className="flex flex-col space-y-3">
                <h3 className="text-lg font-semibold tracking-tight text-aegis-text">
                  {pillar.title}
                </h3>
                <p className="flex-1 text-sm leading-relaxed text-aegis-secondary">
                  {pillar.description}
                </p>
                <button
                  type="button"
                  onClick={() => onOpenWorkspace(pillar.tab)}
                  className="inline-flex w-fit items-center gap-1.5 pt-2 text-sm font-medium text-aegis-text transition hover:text-aegis-gold"
                >
                  {pillar.action}
                  <ArrowRightIcon width={14} height={14} />
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Clean bottom CTA strip */}
      <section className="border-t border-aegis-border">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-6 px-5 py-16 md:flex-row md:items-center">
          <div>
            <h2 className="text-xl font-semibold tracking-tight text-aegis-text">
              Ready to inspect suspicious content?
            </h2>
            <p className="mt-1 text-sm text-aegis-secondary">
              Run local scans immediately — no account or database required.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => onOpenWorkspace("architecture")}
              className="ui-btn-secondary"
            >
              View architecture
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkspace("trust")}
              className="ui-btn-ink"
            >
              Open workspace
              <ArrowRightIcon width={15} height={15} />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
