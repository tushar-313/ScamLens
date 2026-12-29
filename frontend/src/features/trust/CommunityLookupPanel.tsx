import { useEffect, useState, type FormEvent } from "react";
import {
  ARCHETYPE_DISPLAY_LABELS,
  trustApi,
  type CommunityLookupResult,
  type CommunitySummary,
  type ScamArchetypeKey,
} from "../../services/trust";

const ARCHETYPE_OPTIONS: ScamArchetypeKey[] = [
  "phishing_impersonation",
  "investment_crypto",
  "fake_ecommerce",
  "job_task_scam",
  "ato_bec",
];

export default function CommunityLookupPanel() {
  const [summary, setSummary] = useState<CommunitySummary | null>(null);
  const [query, setQuery] = useState("");
  const [lookupResult, setLookupResult] = useState<CommunityLookupResult | null>(
    null,
  );
  const [reportIndicator, setReportIndicator] = useState("");
  const [reportCategory, setReportCategory] =
    useState<ScamArchetypeKey>("phishing_impersonation");
  const [reportNote, setReportNote] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function refresh() {
    try {
      const data = await trustApi.community();
      setSummary(data);
    } catch {
      setNotice("Could not load community trust ledger from port 3001.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleLookup(event: FormEvent) {
    event.preventDefault();
    if (!query.trim()) return;
    setBusy(true);
    setNotice("");
    try {
      const res = await trustApi.lookupCommunity(query);
      setLookupResult(res);
    } catch {
      setNotice("Lookup failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleReport(event: FormEvent) {
    event.preventDefault();
    if (!reportIndicator.trim()) return;
    setBusy(true);
    setNotice("");
    try {
      const rec = await trustApi.reportCommunity({
        indicator: reportIndicator,
        category: reportCategory,
        note: reportNote,
      });
      setNotice(
        `Reported ${rec.defangedIndicator} (total reports: ${rec.reportCount}, SHA3-256: ${rec.sha3Hash.slice(0, 12)}…).`,
      );
      setReportIndicator("");
      setReportNote("");
      await refresh();
    } catch {
      setNotice("Could not submit report.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <section className="relative overflow-hidden rounded-xl border border-aegis-border bg-aegis-panel p-6 md:p-8">
        <div className="gold-bar absolute left-0 top-0 h-full w-1.5" />
        <p className="font-mono text-xs uppercase tracking-[0.22em] text-aegis-gold">
          Privacy-Preserving SHA3-256 Threat Ledger
        </p>
        <h2 className="mt-2 text-3xl font-bold text-white">
          Community-Verified <span className="text-aegis-gold">Trust Lookup</span>
        </h2>
        <p className="mt-3 max-w-3xl text-sm text-aegis-muted">
          Check domains, links, or UPI handles against crowd-reported scam indicators —
          hashed locally with <code className="text-aegis-gold-soft">SHA3-256</code> so
          raw private messages are never stored.
        </p>
        {summary && (
          <div className="mt-5 grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-aegis-gold/35 bg-black/60 p-3">
              <p className="font-mono text-[10px] uppercase text-aegis-gold">
                Total Reports
              </p>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {summary.totalReports}
              </p>
            </div>
            {ARCHETYPE_OPTIONS.map((key) => (
              <div
                key={key}
                className="rounded-lg border border-aegis-border bg-black/60 p-3"
              >
                <p className="truncate font-mono text-[10px] uppercase text-zinc-400">
                  {ARCHETYPE_DISPLAY_LABELS[key]}
                </p>
                <p className="mt-1 font-mono text-xl font-bold text-aegis-gold-soft">
                  {summary.byCategory[key]}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {notice && (
        <p
          role="status"
          className="rounded-lg border border-aegis-gold/40 bg-aegis-gold/10 px-4 py-2.5 text-sm text-aegis-gold-soft"
        >
          {notice}
        </p>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Lookup */}
        <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
          <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
            Lookup Domain, URL, or UPI Handle
          </h3>
          <form onSubmit={(e) => void handleLookup(e)} className="mt-4 flex gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. hdfc-kyc-verify.support or refund-desk@ybl"
              className="flex-1 rounded-lg border border-aegis-border bg-black/70 px-3 py-2.5 font-mono text-xs text-white focus:border-aegis-gold focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy || !query.trim()}
              className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase"
            >
              Check
            </button>
          </form>

          {lookupResult && (
            <div className="mt-4 rounded-lg border border-aegis-border bg-black/60 p-4 font-mono text-xs">
              {lookupResult.matched && lookupResult.record ? (
                <div className="space-y-2">
                  <span className="inline-block rounded border border-red-500/45 bg-red-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-red-300">
                    {lookupResult.status.replaceAll("_", " ")}
                  </span>
                  <p className="text-sm font-bold text-white">
                    {lookupResult.record.defangedIndicator}
                  </p>
                  <p className="text-zinc-300">{lookupResult.record.note}</p>
                  <p className="text-[11px] text-aegis-gold-soft">
                    Category: {ARCHETYPE_DISPLAY_LABELS[lookupResult.record.category]} ·{" "}
                    {lookupResult.record.reportCount} report(s) ·{" "}
                    {lookupResult.record.verifiedCount} verified
                  </p>
                  <p className="truncate text-[10px] text-zinc-500">
                    SHA3-256: {lookupResult.sha3Hash}
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  <span className="inline-block rounded border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 text-[10px] uppercase text-sky-300">
                    Unseen Indicator
                  </span>
                  <p className="mt-1 text-zinc-300">
                    No community reports yet for{" "}
                    <span className="text-white">{lookupResult.queryNormalized}</span>.
                    Unseen does not mean safe — run a full scan first.
                  </p>
                  <p className="truncate text-[10px] text-zinc-500">
                    SHA3-256: {lookupResult.sha3Hash}
                  </p>
                </div>
              )}
            </div>
          )}
        </section>

        {/* Submit Report */}
        <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
          <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
            Report a Scam Indicator
          </h3>
          <form onSubmit={(e) => void handleReport(e)} className="mt-4 space-y-3">
            <input
              value={reportIndicator}
              onChange={(e) => setReportIndicator(e.target.value)}
              placeholder="Domain, URL, or UPI ID (no personal data)"
              required
              className="w-full rounded-lg border border-aegis-border bg-black/70 px-3 py-2 font-mono text-xs text-white focus:border-aegis-gold focus:outline-none"
            />
            <select
              value={reportCategory}
              onChange={(e) =>
                setReportCategory(e.target.value as ScamArchetypeKey)
              }
              className="w-full rounded-lg border border-aegis-border bg-black/70 px-3 py-2 text-xs text-white focus:border-aegis-gold focus:outline-none"
            >
              {ARCHETYPE_OPTIONS.map((key) => (
                <option key={key} value={key}>
                  {ARCHETYPE_DISPLAY_LABELS[key]}
                </option>
              ))}
            </select>
            <input
              value={reportNote}
              onChange={(e) => setReportNote(e.target.value)}
              placeholder="Brief anonymized note (e.g. Asked for OTP / prepaid task)"
              maxLength={200}
              className="w-full rounded-lg border border-aegis-border bg-black/70 px-3 py-2 text-xs text-white focus:border-aegis-gold focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy}
              className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase"
            >
              Submit to Ledger
            </button>
          </form>
        </section>
      </div>

      {/* Recent Feed */}
      {summary && (
        <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
              Recent Anonymized Community Indicators
            </h3>
            <span className="font-mono text-[10px] text-zinc-500">
              In-memory SHA3-256 ledger
            </span>
          </div>
          {summary.recent.length === 0 ? (
            <p className="rounded-lg border border-aegis-border bg-black/50 p-4 text-sm text-aegis-muted">
              No indicators reported yet. Submit a domain or UPI handle above (or flag
              one from a scan) to populate the ledger.
            </p>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
              {summary.recent.map((rec) => (
                <div
                  key={rec.sha3Hash}
                  className="rounded-lg border border-aegis-border bg-black/60 p-4 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="rounded border border-red-500/35 bg-red-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-red-300">
                      {rec.reportCount} {rec.reportCount === 1 ? "report" : "reports"}
                    </span>
                    <span className="font-mono text-[10px] text-zinc-500">
                      {rec.indicatorType.toUpperCase()}
                    </span>
                  </div>
                  <p className="mt-2 truncate font-mono font-bold text-aegis-gold-soft">
                    {rec.defangedIndicator}
                  </p>
                  <p className="mt-1 text-[11px] text-zinc-400">
                    {ARCHETYPE_DISPLAY_LABELS[rec.category]}
                  </p>
                  <p className="mt-1.5 text-[11px] text-aegis-muted">{rec.note}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
