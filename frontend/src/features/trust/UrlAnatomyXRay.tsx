import { AlertTriangleIcon } from "../../components/Icons";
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
    // Keep parsed fallback fields
  }

  const rootRisky =
    signal.lookalike_brand ||
    signal.has_suspicious_tld ||
    signal.has_punycode ||
    signal.is_ip_literal;

  return (
    <div className="space-y-3 py-4 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
        <span
          className={`rounded border px-2 py-1 ${
            signal.is_http_only
              ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
          }`}
          title="Protocol"
        >
          {scheme}://
        </span>
        {subdomains && (
          <span
            className={`rounded border px-2 py-1 ${
              signal.subdomain_count >= 2
                ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                : "border-aegis-border bg-aegis-well text-aegis-secondary"
            }`}
            title="Subdomain"
          >
            {subdomains}.
          </span>
        )}
        <span
          className={`rounded border px-2.5 py-1 font-semibold ${
            rootRisky
              ? "border-red-500/45 bg-red-500/15 text-red-800 dark:text-red-200"
              : "border-aegis-gold/40 bg-aegis-gold/10 text-aegis-gold-soft"
          }`}
          title="Registered root domain"
        >
          {rootDomain}
        </span>
        {pathPart && pathPart !== "/" && (
          <span
            className={`max-w-full truncate rounded border px-2 py-1 ${
              signal.suspicious_path_terms.length > 0
                ? "border-orange-500/35 bg-orange-500/10 text-orange-800 dark:text-orange-200"
                : "border-aegis-border bg-aegis-well text-aegis-muted"
            }`}
            title="Path and query"
          >
            {pathPart}
          </span>
        )}
      </div>

      {signal.lookalike_brand && (
        <div className="flex items-start gap-2 rounded-md border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-800 dark:text-red-200">
          <AlertTriangleIcon width={14} height={14} className="mt-0.5 shrink-0" />
          <span>
            References <strong>{signal.lookalike_brand}</strong> inside an
            unofficial root domain (<code className="font-mono">{rootDomain}</code>).
          </span>
        </div>
      )}

      <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-aegis-muted">
        <span className="truncate font-mono text-[11px]">{signal.defanged}</span>
        <span className="tabular">
          Domain age:{" "}
          {signal.domain_age_days !== null
            ? `${signal.domain_age_days} days`
            : signal.rdap_status === "not_applicable"
              ? "local / example"
              : "not checked"}
        </span>
      </div>

      {signal.flags.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {signal.flags.map((flag) => (
            <span
              key={flag}
              className="rounded border border-aegis-border-strong bg-aegis-panel-2 px-2 py-0.5 text-[11px] text-amber-800 dark:text-amber-200"
            >
              {flag.replaceAll("_", " ")}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
