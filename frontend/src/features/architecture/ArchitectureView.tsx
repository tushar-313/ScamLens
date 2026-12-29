export default function ArchitectureView() {
  return (
    <div className="space-y-8">
      <section className="relative overflow-hidden rounded-xl border border-aegis-border bg-aegis-panel p-6 md:p-8">
        <div className="gold-bar absolute left-0 top-0 h-full w-1.5" />
        <p className="font-mono text-xs uppercase tracking-[0.22em] text-aegis-gold">
          Three Services · One Clear Data Path
        </p>
        <h2 className="mt-2 text-3xl font-bold text-white">
          How <span className="text-aegis-gold">AEGIS TRUST</span> &amp; its{" "}
          <span className="text-aegis-gold">PQC Vault Edge</span> Work
        </h2>
        <p className="mt-3 max-w-2xl text-sm leading-relaxed text-aegis-muted">
          Built for CodeSolstice &apos;26 (NSUT Delhi · Team Apex!). AEGIS TRUST delivers
          explainable scam, URL, claim, and media risk analysis — while integrating the
          original AEGIS VAULT post-quantum cryptography module as a zero-knowledge
          evidence locker.
        </p>
      </section>

      <div className="grid gap-5 md:grid-cols-3">
        {[
          {
            step: "01 · FRONTEND",
            title: "React + Vite + Tailwind",
            items: [
              "Multi-format input: text, links & screenshots",
              "Calibrated risk gauge with confidence bounds",
              "Inline evidence highlights & ELA heatmap toggle",
              "Client-side ML-KEM-768 / ML-DSA-65 encryption",
            ],
          },
          {
            step: "02 · TRUST GATEWAY API",
            title: "Node.js + Express + TS",
            items: [
              "Safe URL defanging, homograph & lookalike checks",
              "SSRF-safe RDAP domain-age lookups",
              "Magic-byte MIME verification & SHA3-256 hashing",
              "PostgreSQL-backed Auth & ciphertext-only Vault API",
            ],
          },
          {
            step: "03 · AI ENGINE",
            title: "FastAPI + Pillow + NumPy",
            items: [
              "Urgency, impersonation & credential-scam rules",
              "Pixel-level Error Level Analysis (ELA) forensics",
              "Explicit uncertainty modeling (observed vs. unverified)",
              "Optional Gemini / OpenAI plain-language enrichment",
            ],
          },
        ].map((card) => (
          <section
            key={card.step}
            className="rounded-xl border border-aegis-border bg-aegis-panel p-6"
          >
            <p className="font-mono text-xs tracking-[0.2em] text-aegis-gold">
              {card.step}
            </p>
            <h3 className="mt-2 text-lg font-bold text-white">{card.title}</h3>
            <ul className="mt-4 space-y-2 text-xs leading-relaxed text-aegis-muted">
              {card.items.map((item) => (
                <li key={item} className="flex gap-2">
                  <span className="text-aegis-gold">▸</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>

      <section className="rounded-xl border border-aegis-gold/30 bg-aegis-panel p-6">
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
          Signature Edge · Post-Quantum Evidence Vault
        </p>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-zinc-300">
          When users flag a scam message, phishing link, or doctored screenshot, they can
          seal the entire Trust Briefing inside the integrated{" "}
          <strong className="text-aegis-gold-soft">AEGIS VAULT</strong>. Every record is
          encrypted locally in the browser using{" "}
          <code className="text-aegis-gold">ML-KEM-768</code> (NIST FIPS 203),{" "}
          <code className="text-aegis-gold">AES-256-GCM</code>, and{" "}
          <code className="text-aegis-gold">SHA3-256</code>, then signed with{" "}
          <code className="text-aegis-gold">ML-DSA-65</code> (NIST FIPS 204) — so the
          backend stores only tamper-evident ciphertext.
        </p>
      </section>
    </div>
  );
}
