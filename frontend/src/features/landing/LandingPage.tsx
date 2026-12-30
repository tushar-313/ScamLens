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
        <div className="grid items-center gap-12 lg:grid-cols-12 lg:gap-10">
          {/* Left column */}
          <div className="lg:col-span-6">
            <h1 className="text-[clamp(2.5rem,5.2vw,4rem)] font-bold leading-[1.06] tracking-[-0.035em] text-aegis-text">
              From a Suspicious
              <br />
              Link to Verified,
              <br />
              Tamper-Proof Report
            </h1>

            <p className="mt-6 max-w-xl text-base leading-[1.65] text-aegis-secondary">
              Check suspicious messages, links, QR codes, and altered images —
              whether it’s impersonation, account takeover, harassment, or
              fraud. ScamLens explains what looks risky in plain English and helps
              you keep tamper-proof evidence.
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
                  Broad Coverage
                </p>
                <p className="mt-1 text-xs text-aegis-muted">
                  Scams, fakes &amp; threats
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

          {/* Right column — mascot pointing to tagline */}
          <div className="flex items-center justify-center lg:col-span-6 lg:justify-end">
            <div className="flex items-center gap-3 sm:gap-4">
              <div className="relative shrink-0">
                <img
                  src="/guides/hero-mascot.webp"
                  alt="Friendly ScamLens guide gesturing toward the Check before you trust tagline"
                  width={290}
                  height={483}
                  className="relative z-10 h-auto w-[180px] select-none drop-shadow-[0_14px_24px_rgba(30,20,60,0.12)] sm:w-[225px] lg:w-[250px]"
                />
                <div
                  aria-hidden="true"
                  className="mx-auto -mt-2.5 h-3 w-28 rounded-full bg-[#1e1b4b]/15 blur-md dark:bg-black/45"
                />
              </div>

              <div className="relative z-20 -ml-1 mb-5 max-w-[175px] sm:max-w-[220px]">
                <div className="landing-card relative rounded-2xl px-4 py-3.5 sm:px-5 sm:py-4">
                  <span
                    aria-hidden="true"
                    className="absolute -left-2 top-1/2 h-4 w-4 -translate-y-1/2 rotate-45 border-b border-l border-aegis-border bg-aegis-panel"
                  />
                  <p className="text-[18px] font-bold leading-[1.2] tracking-[-0.02em] text-[#2563eb] dark:text-[#60a5fa] sm:text-[23px]">
                    Check before
                    <br />
                    you trust.
                  </p>
                </div>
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
              How ScamLens helps you stay safe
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
