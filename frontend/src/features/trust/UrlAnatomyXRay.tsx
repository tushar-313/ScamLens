import type { UrlSignal } from "../../services/trust";

interface Props {
  signal: UrlSignal;
}

export default function UrlAnatomyXRay({ signal }: Props) {
  let scheme = signal.scheme || "https";
  let subdomains = "";
  let rootDomain = signal.host || "unknown";
  let pathPart = "";

  try {
    const raw = /^https?:\/\//i.test(signal.original)
      ? signal.original
      : `https://${signal.original}`;
    const parsed = new URL(raw);
    scheme = parsed.protocol.replace(":", "");
    const parts = parsed.hostname.split(".").filter(Boolean);
    if (!signal.is_ip_literal && parts.length > 2) {
      const lastTwo = parts.slice(-2).join(".");
      const rootCount =
        ["co.in", "co.uk", "org.in", "gov.in"].includes(lastTwo) &&
        parts.length >= 3
          ? 3
          : 2;
      subdomains = parts.slice(0, -rootCount).join(".");
      rootDomain = parts.slice(-rootCount).join(".");
    } else {
      rootDomain = parsed.hostname;
    }
    pathPart = `${parsed.pathname}${parsed.search}`;
  } catch {
    // fallback to signal fields
  }

  return (
    <div className="rounded-lg border border-aegis-border bg-black/65 p-4 font-mono text-xs">
      <p className="text-[10px] uppercase tracking-[0.18em] text-zinc-500">
        Link Anatomy X-Ray (Never auto-opened)
      </p>
      <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
        <span
          className={`rounded border px-2 py-1 text-[11px] ${
            signal.is_http_only
              ? "border-amber-500/45 bg-amber-500/15 text-amber-200"
              : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
          }`}
          title="Protocol"
        >
          {scheme}://
        </span>
        {subdomains && (
          <span
            className={`rounded border px-2 py-1 text-[11px] ${
              signal.subdomain_count >= 2
                ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                : "border-zinc-700 bg-zinc-900 text-zinc-300"
            }`}
            title="Subdomain (can be set freely by attackers)"
          >
            {subdomains}.
          </span>
        )}
        <span
          className={`rounded border px-2.5 py-1 text-[11px] font-bold ${
            signal.lookalike_brand || signal.has_suspicious_tld || signal.has_punycode || signal.is_ip_literal
              ? "border-red-500/55 bg-red-500/20 text-red-200"
              : "border-aegis-gold/45 bg-aegis-gold/10 text-aegis-gold-soft"
          }`}
          title="True registered root domain"
        >
          {rootDomain}
        </span>
        {pathPart && pathPart !== "/" && (
          <span
            className={`max-w-full truncate rounded border px-2 py-1 text-[11px] ${
              signal.suspicious_path_terms.length > 0
                ? "border-orange-500/40 bg-orange-500/15 text-orange-200"
                : "border-zinc-800 bg-zinc-950 text-zinc-400"
            }`}
            title="Path and query parameters"
          >
            {pathPart}
          </span>
        )}
      </div>

      {signal.lookalike_brand && (
        <div className="mt-3 rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-[11px] text-red-200">
          <strong>Brand Spoof Alert:</strong> References{" "}
          <span className="underline">{signal.lookalike_brand}</span> inside an
          unofficial domain (<span className="text-white">{rootDomain}</span>).
        </div>
      )}

      <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-aegis-muted">
        <span>Defanged: {signal.defanged}</span>
        <span>
          RDAP Age:{" "}
          {signal.domain_age_days !== null
            ? `${signal.domain_age_days} days`
            : signal.rdap_status}
        </span>
      </div>

      {signal.flags.length > 0 && (
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {signal.flags.map((flag) => (
            <span
              key={flag}
              className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[10px] text-amber-200"
            >
              {flag.replaceAll("_", " ")}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
