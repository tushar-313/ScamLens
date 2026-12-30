import { useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  HelpCircleIcon,
} from "../../components/Icons";
import {
  ARCHETYPE_DISPLAY_LABELS,
  trustApi,
  type CommunityLookupResult,
  type CommunitySummary,
  type ScamArchetypeKey,
} from "../../services/trust";
import ScamTrendsSection from "./ScamTrendsSection";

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
  const [lookupResult, setLookupResult] =
    useState<CommunityLookupResult | null>(null);
  const [reportIndicator, setReportIndicator] = useState("");
  const [reportCategory, setReportCategory] = useState<ScamArchetypeKey>(
    "phishing_impersonation",
  );
  const [reportNote, setReportNote] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function refresh() {
    try {
      const data = await trustApi.community();
      setSummary(data);
    } catch {
      setNotice("Could not reach the community ledger on port 3001.");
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
      setNotice("Lookup request failed. Confirm the backend is running.");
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
        `Added report for ${rec.defangedIndicator} (${rec.reportCount} total).`,
      );
      setReportIndicator("");
      setReportNote("");
      await refresh();
    } catch {
      setNotice("Could not submit report. Check the indicator and try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <header className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div className="max-w-2xl space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
            Community trust lookup
          </h1>
          <p className="text-sm leading-relaxed text-aegis-secondary">
            Check or report domains, links, and UPI handles using normalized{" "}
            <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-gold-soft">
              SHA3-256
            </code>{" "}
            hashes. Reports are anonymous, unverified, and stored in memory
            until restart. Indicator labels and report notes are public; do not
            submit private information.
          </p>
        </div>

        {summary && (
          <div className="flex items-center gap-6 border-l border-aegis-border pl-5 text-sm">
            <div>
              <p className="tabular font-mono text-xl font-semibold text-aegis-text">
                {summary.totalIndicators}
              </p>
              <p className="text-xs text-aegis-muted">Indicators</p>
            </div>
            <div>
              <p className="tabular font-mono text-xl font-semibold text-aegis-gold">
                {summary.totalReports}
              </p>
              <p className="text-xs text-aegis-muted">Reports</p>
            </div>
          </div>
        )}
      </header>

      {notice && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 px-4 py-3 text-sm text-aegis-gold-soft"
        >
          <CheckCircleIcon width={16} height={16} className="shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="ui-panel p-6">
          <h2 className="text-base font-semibold text-aegis-text">
            Check an indicator
          </h2>
          <p className="mt-1 text-xs text-aegis-muted">
            Paste a URL, domain, or UPI handle to check existing reports.
          </p>
          <form
            onSubmit={(e) => void handleLookup(e)}
            className="mt-4 flex gap-2.5"
          >
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="domain.example or name@upi"
              className="ui-input flex-1 px-3 py-2 font-mono text-xs"
              aria-label="Indicator to look up"
            />
            <button
              type="submit"
              disabled={busy || !query.trim()}
              className="ui-btn-primary shrink-0"
            >
              Check
            </button>
          </form>

          {lookupResult && (
            <div className="mt-5 border-t border-aegis-border pt-4">
              {lookupResult.matched && lookupResult.record ? (
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-sm font-medium text-red-700 dark:text-red-300">
                    <AlertTriangleIcon width={16} height={16} />
                    <span>
                      {lookupResult.status === "community_verified"
                        ? "Verified scam report"
                        : "Reported by community"}
                    </span>
                  </div>
                  <p className="font-mono text-sm font-medium text-aegis-text">
                    {lookupResult.record.defangedIndicator}
                  </p>
                  <p className="text-xs leading-relaxed text-aegis-secondary">
                    {lookupResult.record.note}
                  </p>
                  <p className="tabular text-xs text-aegis-muted">
                    {ARCHETYPE_DISPLAY_LABELS[lookupResult.record.category]} ·{" "}
                    {lookupResult.record.reportCount} report(s) ·{" "}
                    {lookupResult.record.verifiedCount} verified
                  </p>
                  <p className="truncate font-mono text-[11px] text-aegis-muted">
                    SHA3-256: {lookupResult.sha3Hash}
                  </p>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-sm font-medium text-sky-700 dark:text-sky-300">
                    <HelpCircleIcon width={16} height={16} />
                    <span>No reports yet</span>
                  </div>
                  <p className="text-xs leading-relaxed text-aegis-secondary">
                    Nothing matched{" "}
                    <code className="font-mono text-aegis-text">
                      {lookupResult.queryNormalized}
                    </code>
                    . Absence of reports does not confirm safety — inspect it in
                    the Scanner.
                  </p>
                  <p className="truncate font-mono text-[11px] text-aegis-muted">
                    SHA3-256: {lookupResult.sha3Hash}
                  </p>
                </div>
              )}
            </div>
          )}
        </section>

        <section className="ui-panel p-6">
          <h2 className="text-base font-semibold text-aegis-text">
            Report an indicator
          </h2>
          <p className="mt-1 text-xs text-aegis-muted">
            Submit only the suspicious domain, URL, or UPI ID — omit personal
            details.
          </p>
          <form
            onSubmit={(e) => void handleReport(e)}
            className="mt-4 space-y-3"
          >
            <div>
              <label htmlFor="report-indicator" className="ui-label">
                Domain, URL, or UPI ID
              </label>
              <input
                id="report-indicator"
                value={reportIndicator}
                onChange={(e) => setReportIndicator(e.target.value)}
                placeholder="https://suspicious.example or handle@upi"
                required
                className="ui-input px-3 py-2 font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="report-category" className="ui-label">
                Category
              </label>
              <select
                id="report-category"
                value={reportCategory}
                onChange={(e) =>
                  setReportCategory(e.target.value as ScamArchetypeKey)
                }
                className="ui-input px-3 py-2 text-sm"
              >
                {ARCHETYPE_OPTIONS.map((key) => (
                  <option key={key} value={key}>
                    {ARCHETYPE_DISPLAY_LABELS[key]}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="report-note" className="ui-label">
                Short note (optional)
              </label>
              <input
                id="report-note"
                value={reportNote}
                onChange={(e) => setReportNote(e.target.value)}
                placeholder="e.g. Requested OTP after urgent suspension notice"
                maxLength={200}
                className="ui-input px-3 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !reportIndicator.trim()}
              className="ui-btn-primary"
            >
              Submit report
            </button>
          </form>
        </section>
      </div>

      {summary && (
        <section className="ui-panel overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-aegis-border px-6 py-4">
            <h2 className="text-sm font-semibold text-aegis-text">
              Recent reported indicators
            </h2>
            <span className="text-xs text-aegis-muted">
              In-memory session ledger
            </span>
          </div>

          {summary.recent.length === 0 ? (
            <div className="px-6 py-10 text-center">
              <p className="text-sm font-medium text-aegis-text">
                The ledger is empty
              </p>
              <p className="mt-1 text-xs text-aegis-muted">
                Report a suspicious domain or UPI handle above, or flag one
                directly from Scanner results.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-aegis-border text-xs text-aegis-muted">
                  <tr>
                    <th className="px-6 py-3 font-medium">Indicator</th>
                    <th className="px-4 py-3 font-medium">Category</th>
                    <th className="px-4 py-3 font-medium">Type</th>
                    <th className="px-4 py-3 text-right font-medium">
                      Reports
                    </th>
                    <th className="px-6 py-3 font-medium">Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-aegis-border">
                  {summary.recent.map((rec) => (
                    <tr
                      key={rec.sha3Hash}
                      className="transition hover:bg-aegis-panel-2"
                    >
                      <td className="px-6 py-3 font-mono text-xs text-aegis-gold-soft">
                        {rec.defangedIndicator}
                      </td>
                      <td className="px-4 py-3 text-xs text-aegis-text">
                        {ARCHETYPE_DISPLAY_LABELS[rec.category]}
                      </td>
                      <td className="px-4 py-3 text-xs uppercase text-aegis-muted">
                        {rec.indicatorType}
                      </td>
                      <td className="tabular px-4 py-3 text-right font-mono text-xs text-aegis-text">
                        {rec.reportCount}
                      </td>
                      <td className="max-w-xs truncate px-6 py-3 text-xs text-aegis-secondary">
                        {rec.note}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <ScamTrendsSection />
    </div>
  );
}
