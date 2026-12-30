import AddToChromeButton from "../../components/AddToChromeButton";
import { ArrowRightIcon } from "../../components/Icons";
import type { TrustStatus } from "../../services/trust";

interface Props {
  status: TrustStatus | null;
  onOpenWorkspace: (tab?: "trust" | "community" | "vault") => void;
}

const PILLARS = [
  {
    title: "Clear, Plain-English Answers",
    description:
      "Instead of confusing labels, you see exactly which words look risky, why they matter, and simple steps to stay safe.",
    action: "Open scanner",
    tab: "trust" as const,
  },
  {
    title: "All-in-One Scam Protection",
    description:
      "Check suspicious SMS, emails, links, QR payment codes, and screenshots — plus spot the most common lures in our Watch List.",
    action: "Check community lookup",
    tab: "community" as const,
  },
  {
    title: "Tamper-Proof Reports",
    description:
      "Save or share any report with a built-in digital seal so anyone can confirm it was never changed or faked later.",
    action: "Open private vault",
    tab: "vault" as const,
  },
];

export default function LandingPage({ onOpenWorkspace }: Props) {
  return (
    <div className="bg-aegis-bg text-aegis-text">
      {/* Split editorial hero */}
      <section className="mx-auto max-w-6xl px-5 pb-20 pt-16 md:pb-28 md:pt-24">
        <div className="grid items-center gap-12 lg:grid-cols-12 lg:gap-14">
          {/* Left column */}
          <div className="lg:col-span-7">
            <div className="inline-flex items-center gap-2 rounded-full border border-aegis-border bg-aegis-panel px-3.5 py-1.5 text-xs font-medium text-aegis-secondary">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              <span>Scam Checker · QR Safety · Private Evidence Vault</span>
            </div>

            <h1 className="mt-7 text-[clamp(2.5rem,5.2vw,4rem)] font-bold leading-[1.06] tracking-[-0.035em] text-aegis-text">
              From a Suspicious
              <br />
              Link to Verified,
              <br />
              Tamper-Proof Report
            </h1>

            <p className="mt-6 max-w-xl text-base leading-[1.65] text-aegis-secondary">
              Paste a sketchy message, link, QR code, or screenshot before you
              reply or pay. Aegis explains what looks risky in plain English,
              guides you on what to do next, and lets you lock your reports
              privately.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onOpenWorkspace("trust")}
                className="ui-btn-ink"
              >
                Open workspace
                <ArrowRightIcon width={15} height={15} />
              </button>
              <AddToChromeButton className="py-2.5 text-sm" />
            </div>

            {/* Clean horizontal metric strip */}
            <div className="mt-12 grid max-w-lg grid-cols-3 gap-6 border-t border-aegis-border pt-7">
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  5 Types
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Top scam patterns
                </p>
              </div>
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  Private
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Locked on your device
                </p>
              </div>
              <div>
                <p className="tabular text-xl font-semibold tracking-tight text-aegis-text">
                  Safe
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Links never auto-open
                </p>
              </div>
            </div>
          </div>

          {/* Right column — friendly preview card */}
          <div className="lg:col-span-5">
            <div className="landing-card p-6 md:p-7">
              <div className="flex items-center justify-between gap-3 pb-4">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold tracking-wide text-aegis-text">
                    SAFETY CHECK
                  </span>
                  <span className="rounded border border-aegis-border bg-aegis-panel-2 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-aegis-secondary">
                    Ready
                  </span>
                </div>
                <span className="text-[11px] uppercase tracking-wider text-aegis-muted">
                  Private Mode
                </span>
              </div>

              <div className="border-t border-aegis-border py-5">
                <p className="text-[11px] font-medium uppercase tracking-wider text-aegis-muted">
                  What we check
                </p>
                <p className="mt-2 text-[15px] font-semibold leading-snug text-aegis-text">
                  Messages, website links, QR payment codes, and screenshots —
                  explained without jargon
                </p>

                <div className="mt-5 grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                    <p className="text-[11px] text-aegis-muted">
                      Link Preview
                    </p>
                    <p className="mt-1 text-xs font-semibold text-aegis-text">
                      Never opened blindly
                    </p>
                  </div>
                  <div className="rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                    <p className="text-[11px] text-aegis-muted">
                      Photo Check
                    </p>
                    <p className="mt-1 text-xs font-semibold text-aegis-text">
                      Signs of editing
                    </p>
                  </div>
                </div>

                <div className="mt-3 rounded-lg border border-aegis-border bg-aegis-well p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-aegis-text">
                      Saved Evidence · Tamper-Protected
                    </p>
                    <span className="rounded border border-aegis-border bg-aegis-panel px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-aegis-muted">
                      On-Device
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-aegis-muted">
                    Reports stay locked on your device with a verifiable seal
                  </p>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 border-t border-aegis-border pt-4 text-xs text-aegis-muted">
                <span>No account required</span>
                <span>Browser extension available</span>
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
              How Aegis helps you stay safe
            </h2>
            <p className="mt-2.5 text-sm leading-relaxed text-aegis-secondary">
              Built so anyone can tell why a message looks suspicious, what to
              avoid, and how to keep proof.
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
                  className="inline-flex w-fit cursor-pointer items-center gap-1.5 pt-2 text-sm font-medium text-aegis-text transition hover:text-aegis-gold"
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
      <section className="border-t border-aegis-border bg-aegis-well">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-6 px-5 py-16 md:flex-row md:items-center">
          <div>
            <h2 className="text-xl font-semibold tracking-tight text-aegis-text">
              Ready to check a suspicious message?
            </h2>
            <p className="mt-1 text-sm text-aegis-secondary">
              Run checks right away — no sign-up required.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <AddToChromeButton className="py-2.5 text-sm" />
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
