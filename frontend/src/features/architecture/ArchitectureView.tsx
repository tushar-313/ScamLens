import { GlobeIcon, LockIcon, ScanIcon, ShieldIcon } from "../../components/Icons";

const SERVICES = [
  {
    icon: GlobeIcon,
    title: "Web App & Chrome Extension",
    summary:
      "React, Vite, and Tailwind frontend paired with a Manifest V3 browser companion for active-tab and right-click scanning.",
    details: [
      "Message, URL, QR/UPI code, and screenshot inspection",
      "Calibrated risk score with uncertainty interval",
      "Local QR decoding via jsQR before opening links",
    ],
  },
  {
    icon: ShieldIcon,
    title: "Trust Gateway API",
    summary:
      "Node.js and Express gateway that normalizes inputs, checks domain age and file headers, and hosts the SHA3-256 community ledger.",
    details: [
      "Safe URL defanging and lookalike/homograph checks",
      "SSRF-safe RDAP domain-age lookup with timeout",
      "Magic-byte MIME verification and SHA3-256 hashing",
    ],
  },
  {
    icon: ScanIcon,
    title: "AI Analysis Engine",
    summary:
      "FastAPI detector scoring the top five global scam patterns, UPI quishing intents, Unicode evasion, and image compression anomalies.",
    details: [
      "Deterministic text rules with character-span highlights",
      "Pixel-level Error Level Analysis (ELA) preview",
      "Optional Gemini or OpenAI explanation enrichment",
    ],
  },
];

export default function ArchitectureView() {
  return (
    <div className="space-y-10">
      <header className="max-w-2xl space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
          System architecture
        </h1>
        <p className="text-sm leading-relaxed text-aegis-secondary">
          Three services handle inspection in sequence while keeping raw user
          secrets client-side. Untrusted URLs are never fetched blindly by the
          server.
        </p>
      </header>

      <section className="ui-panel divide-y divide-aegis-border md:grid md:grid-cols-3 md:divide-x md:divide-y-0">
        {SERVICES.map((svc) => {
          const Icon = svc.icon;
          return (
            <div key={svc.title} className="space-y-4 p-6">
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-aegis-border-strong bg-aegis-panel-2 text-aegis-gold">
                <Icon width={18} height={18} />
              </span>
              <div className="space-y-1.5">
                <h2 className="text-base font-semibold text-aegis-text">
                  {svc.title}
                </h2>
                <p className="text-sm leading-relaxed text-aegis-secondary">
                  {svc.summary}
                </p>
              </div>
              <ul className="space-y-2 border-t border-aegis-border pt-4 text-xs leading-relaxed text-aegis-muted">
                {svc.details.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
          );
        })}
      </section>

      <section className="ui-panel flex flex-col gap-5 p-6 md:flex-row md:items-start md:justify-between md:p-7">
        <div className="flex items-start gap-4">
          <span className="mt-0.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 text-aegis-gold">
            <LockIcon width={18} height={18} />
          </span>
          <div className="max-w-2xl space-y-1.5">
            <h2 className="text-base font-semibold text-aegis-text">
              Post-quantum evidence vault
            </h2>
            <p className="text-sm leading-relaxed text-aegis-secondary">
              Flagged reports can be sealed client-side in the browser using{" "}
              <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
                ML-KEM-768
              </code>
              ,{" "}
              <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
                AES-256-GCM
              </code>
              , and{" "}
              <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
                SHA3-256
              </code>
              , signed with{" "}
              <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
                ML-DSA-65
              </code>
              . Exported proof cards verify offline without a server; persistent
              vault storage stores ciphertext only.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
