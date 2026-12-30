import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  FileCheckIcon,
  HelpCircleIcon,
  ImageIcon,
  QrCodeIcon,
  ScanIcon,
  ShieldAlertIcon,
} from "../../components/Icons";
import {
  formatVaultReport,
  trustApi,
  TrustApiError,
  type DemoSample,
  type ScamArchetypeKey,
  type Severity,
  type TextHighlight,
  type TrustAnalysisResult,
  type TrustStatus,
} from "../../services/trust";
import QrScanner from "./QrScanner";
import UrlAnatomyXRay from "./UrlAnatomyXRay";

interface Props {
  onSealToVault: (draft: { title: string; body: string }) => void;
  onExportProof: (result: TrustAnalysisResult) => void;
  status: TrustStatus | null;
}

const MAX_FILE_BYTES = 5 * 1024 * 1024;

function bandMeta(band: TrustAnalysisResult["risk_band"]): {
  label: string;
  barClass: string;
  badgeClass: string;
  textClass: string;
} {
  switch (band) {
    case "critical":
      return {
        label: "Critical risk",
        barClass: "bg-red-500",
        badgeClass:
          "border-red-500/35 bg-red-500/12 text-red-700 dark:text-red-300",
        textClass: "text-red-600 dark:text-red-400",
      };
    case "elevated":
      return {
        label: "Elevated risk",
        barClass: "bg-amber-500",
        badgeClass:
          "border-amber-500/35 bg-amber-500/12 text-amber-700 dark:text-amber-300",
        textClass: "text-amber-700 dark:text-amber-400",
      };
    case "guarded":
      return {
        label: "Guarded",
        barClass: "bg-aegis-gold",
        badgeClass:
          "border-aegis-gold/35 bg-aegis-gold/12 text-aegis-gold-soft",
        textClass: "text-aegis-gold",
      };
    default:
      return {
        label: "Low signal",
        barClass: "bg-emerald-500",
        badgeClass:
          "border-emerald-500/35 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
        textClass: "text-emerald-700 dark:text-emerald-400",
      };
  }
}

function severityPill(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "border-red-500/35 bg-red-500/12 text-red-700 dark:text-red-300";
    case "high":
      return "border-orange-500/35 bg-orange-500/12 text-orange-700 dark:text-orange-300";
    case "medium":
      return "border-aegis-gold/35 bg-aegis-gold/12 text-aegis-gold-soft";
    case "low":
      return "border-sky-500/30 bg-sky-500/12 text-sky-700 dark:text-sky-300";
    default:
      return "border-aegis-border-strong bg-aegis-panel-2 text-aegis-secondary";
  }
}

function renderHighlightedText(text: string, highlights: TextHighlight[]) {
  if (!text || highlights.length === 0) return text;
  const sorted = [...highlights].sort((a, b) => a.start - b.start);
  const parts: Array<{ key: string; node: React.ReactNode }> = [];
  let cursor = 0;

  for (const h of sorted) {
    if (h.start < cursor || h.start >= text.length) continue;
    if (h.start > cursor) {
      parts.push({ key: `t-${cursor}`, node: text.slice(cursor, h.start) });
    }
    const end = Math.min(text.length, h.end);
    const markStyle =
      h.category === "misinformation"
        ? "border-sky-400/50 bg-sky-500/15 text-sky-900 dark:text-sky-100"
        : h.severity === "critical" || h.severity === "high"
          ? "border-red-400/50 bg-red-500/15 text-red-900 dark:text-red-100"
          : "border-aegis-gold/55 bg-aegis-gold/15 text-aegis-gold-soft";
    parts.push({
      key: `h-${h.start}-${end}`,
      node: (
        <mark
          title={`${h.label}: ${h.explanation}`}
          className={`rounded border px-1 py-0.5 font-medium ${markStyle}`}
        >
          {text.slice(h.start, end)}
        </mark>
      ),
    });
    cursor = end;
  }
  if (cursor < text.length) {
    parts.push({ key: `t-${cursor}-end`, node: text.slice(cursor) });
  }
  return parts.map((p) => <span key={p.key}>{p.node}</span>);
}

export default function TrustAssistant({
  onSealToVault,
  onExportProof,
  status,
}: Props) {
  const [samples, setSamples] = useState<DemoSample[]>([]);
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [showQr, setShowQr] = useState(false);
  const [mediaFile, setMediaFile] = useState<{
    name: string;
    mime: string;
    size: number;
    dataUrl: string;
  } | null>(null);
  const [result, setResult] = useState<TrustAnalysisResult | null>(null);
  const [scannedText, setScannedText] = useState("");
  const [error, setError] = useState("");
  const [reportNotice, setReportNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [showEla, setShowEla] = useState(false);
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    void trustApi
      .samples()
      .then(setSamples)
      .catch(() => setSamples([]));
  }, []);

  const hasInput = Boolean(text.trim() || url.trim() || mediaFile);
  const meta = result
    ? result.gateway.engineStatus === "degraded"
      ? { ...bandMeta("guarded"), label: "Incomplete scan" }
      : bandMeta(result.risk_band)
    : null;

  const groupedEvidence = useMemo(() => {
    if (!result) return { observed: [], unverified: [], benign: [] };
    return {
      observed: result.evidence.filter((e) => e.status === "observed"),
      unverified: result.evidence.filter((e) => e.status === "unverified"),
      benign: result.evidence.filter((e) => e.status === "benign"),
    };
  }, [result]);

  const matchedCommunity = useMemo(
    () =>
      (result?.community_matches ?? []).filter((m) => m.matched && m.record),
    [result],
  );

  function loadSample(sample: DemoSample) {
    setText(sample.text);
    setUrl(sample.url);
    setMediaFile(null);
    setError("");
    setReportNotice("");
    setResult(null);
    setCheckedSteps({});
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setMediaFile(null);
    if (
      !["image/png", "image/jpeg", "image/webp", "image/gif"].includes(
        file.type,
      )
    ) {
      setError("Choose a PNG, JPEG, WebP, or GIF image.");
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setError("Image exceeds the 5 MB limit.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setMediaFile({
          name: file.name,
          mime: file.type || "application/octet-stream",
          size: file.size,
          dataUrl: reader.result,
        });
        setError("");
      }
    };
    reader.onerror = () => setError("Could not read the selected image.");
    reader.readAsDataURL(file);
  }

  async function executeScan(payload: {
    text: string;
    url?: string;
    source_channel?: "web" | "sms" | "qr" | "extension" | "email";
  }) {
    setBusy(true);
    setResult(null);
    setError("");
    setReportNotice("");
    setShowEla(false);
    setCheckedSteps({});
    try {
      const response = await trustApi.analyze({
        text: payload.text,
        url: payload.url?.trim() || undefined,
        source_channel: payload.source_channel,
        media: mediaFile
          ? {
              base64_data: mediaFile.dataUrl,
              mime_type: mediaFile.mime,
              file_name: mediaFile.name,
            }
          : undefined,
      });
      setResult(response);
      setScannedText(payload.text);
    } catch (err) {
      if (err instanceof TrustApiError) {
        setError(err.message);
      } else {
        setError("Could not reach the Trust Gateway. Please retry.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function runAnalysis(event: FormEvent) {
    event.preventDefault();
    if (!hasInput) return;
    await executeScan({ text, url, source_channel: "web" });
  }

  function handleQrDecoded(decoded: string) {
    setUrl(decoded);
    setShowQr(false);
    void executeScan({
      text: text || `QR payload decoded: ${decoded}`,
      url: decoded,
      source_channel: "qr",
    });
  }

  async function flagToCommunity() {
    if (!result) return;
    const indicator =
      result.upi_signals?.[0]?.payee_address ?? result.url_signals[0]?.original;
    if (!indicator) return;
    const category: ScamArchetypeKey =
      result.primary_archetype ?? "phishing_impersonation";
    try {
      const rec = await trustApi.reportCommunity({
        indicator,
        category,
        note: `Flagged from Scanner (${result.risk_score}/100).`,
      });
      setReportNotice(
        `Reported ${rec.defangedIndicator} to Community Lookup (${rec.reportCount} total).`,
      );
    } catch {
      setReportNotice("Could not submit report to Community Lookup.");
    }
  }

  function resetAll() {
    setText("");
    setUrl("");
    setMediaFile(null);
    setResult(null);
    setScannedText("");
    setError("");
    setReportNotice("");
    setCheckedSteps({});
    setShowEla(false);
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  return (
    <div className="space-y-8">
      {/* Page header — calm, authoritative, zero eyebrow */}
      <header className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div className="max-w-2xl space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
            Inspect a message, link, QR code, or screenshot
          </h1>
          <p className="text-sm leading-relaxed text-aegis-secondary">
            Evaluates phishing, crypto fraud, fake stores, job/task scams, and
            BEC with highlighted evidence, heuristic uncertainty bounds, and
            practical next steps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-aegis-muted">
          <span className="ui-pill">
            ELA {status?.aiEngine.forensicsEnabled ? "ready" : "off"}
          </span>
          {status?.aiEngine.llmEnabled && (
            <span className="ui-pill text-aegis-gold-soft">
              LLM: {status.aiEngine.llmProvider}
            </span>
          )}
        </div>
      </header>

      {/* Primary input panel */}
      <form
        onSubmit={(event) => void runAnalysis(event)}
        className="ui-panel space-y-5 p-6"
      >
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="space-y-4 lg:col-span-2">
            <div>
              <label htmlFor="scan-text" className="ui-label">
                Message, email, offer, or claim
              </label>
              <textarea
                id="scan-text"
                rows={5}
                value={text}
                onChange={(event) => setText(event.target.value)}
                placeholder="Paste suspicious text here…"
                className="ui-input px-3.5 py-2.5"
              />
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="scan-url" className="ui-label mb-0">
                  URL or UPI payment link{" "}
                  <span className="font-normal text-aegis-muted">
                    (optional)
                  </span>
                </label>
                <button
                  type="button"
                  onClick={() => setShowQr((prev) => !prev)}
                  className="ui-btn-ghost py-1 text-xs text-aegis-gold-soft hover:text-aegis-gold"
                >
                  <QrCodeIcon width={14} height={14} />
                  {showQr ? "Hide QR decoder" : "Decode QR image"}
                </button>
              </div>
              <input
                id="scan-url"
                type="text"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://example.com/login  or  upi://pay?pa=…"
                className="ui-input px-3.5 py-2.5 font-mono text-xs"
              />
            </div>

            {showQr && <QrScanner onDecoded={handleQrDecoded} />}
          </div>

          <div className="flex flex-col">
            <span className="ui-label">
              Screenshot or photo{" "}
              <span className="font-normal text-aegis-muted">(optional)</span>
            </span>
            <label className="flex flex-1 cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-aegis-border-strong bg-aegis-well p-5 text-center transition hover:border-aegis-gold/60 hover:bg-aegis-panel-2">
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif"
                onChange={onFileChange}
                className="sr-only"
              />
              {mediaFile ? (
                <div className="w-full space-y-2">
                  <img
                    src={mediaFile.dataUrl}
                    alt="Uploaded media preview"
                    className="mx-auto max-h-36 rounded border border-aegis-border object-contain"
                  />
                  <p className="truncate text-xs font-medium text-aegis-text">
                    {mediaFile.name}
                  </p>
                  <p className="tabular text-xs text-aegis-muted">
                    {(mediaFile.size / 1024).toFixed(1)} KB · Click to replace
                  </p>
                </div>
              ) : (
                <div className="space-y-2">
                  <span className="mx-auto inline-flex h-10 w-10 items-center justify-center rounded-lg border border-aegis-border-strong bg-aegis-panel text-aegis-secondary">
                    <ImageIcon width={18} height={18} />
                  </span>
                  <p className="text-sm font-medium text-aegis-text">
                    Choose an image
                  </p>
                  <p className="text-xs text-aegis-muted">
                    PNG, JPEG, WebP, GIF · up to 5 MB / 16 MP
                  </p>
                </div>
              )}
            </label>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-2.5 text-sm text-red-800 dark:text-red-200"
          >
            <AlertTriangleIcon width={16} height={16} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-aegis-border pt-4">
          <div className="flex flex-wrap items-center gap-2">
            {samples.length > 0 && (
              <>
                <span className="text-xs text-aegis-muted">Examples:</span>
                {samples.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => loadSample(sample)}
                    className="rounded-md border border-aegis-border bg-aegis-well px-2.5 py-1 text-xs text-aegis-secondary transition hover:border-aegis-border-strong hover:text-aegis-text"
                    title={sample.description}
                  >
                    {sample.title}
                  </button>
                ))}
              </>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            {hasInput && (
              <button type="button" onClick={resetAll} className="ui-btn-ghost">
                Clear
              </button>
            )}
            <button
              type="submit"
              disabled={!hasInput || busy}
              className="ui-btn-primary"
            >
              <ScanIcon width={15} height={15} />
              {busy ? "Analyzing…" : "Run inspection"}
            </button>
          </div>
        </div>
      </form>

      {/* Briefing output */}
      {result && meta && (
        <div className="space-y-6">
          {result.gateway.engineStatus === "degraded" && (
            <div className="flex items-center gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
              <AlertTriangleIcon width={16} height={16} className="shrink-0" />
              <span>
                AI analysis unavailable — showing gateway URL and file-header
                signals only.
              </span>
            </div>
          )}

          {matchedCommunity.length > 0 && (
            <div className="flex items-start gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-800 dark:text-red-200">
              <ShieldAlertIcon
                width={18}
                height={18}
                className="mt-0.5 shrink-0"
              />
              <div className="space-y-1">
                <p className="font-medium text-red-900 dark:text-red-100">
                  Community ledger match
                </p>
                {matchedCommunity.map((m) => (
                  <p
                    key={m.sha3Hash}
                    className="text-xs text-red-800 dark:text-red-100/90"
                  >
                    <code className="font-mono">
                      {m.record?.defangedIndicator}
                    </code>{" "}
                    — {m.record?.reportCount} report(s). {m.record?.note}
                  </p>
                ))}
              </div>
            </div>
          )}

          {reportNotice && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 px-4 py-2.5 text-sm text-aegis-gold-soft"
            >
              <CheckCircleIcon width={16} height={16} className="shrink-0" />
              <span>{reportNotice}</span>
            </div>
          )}

          {/* Summary & Risk Gauge */}
          <section className="ui-panel p-6 md:p-7">
            <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-start">
              <div className="max-w-2xl space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${meta.badgeClass}`}
                  >
                    {meta.label}
                  </span>
                  <span className="tabular ui-pill text-aegis-secondary">
                    Uncertainty: {result.uncertainty.level} (±
                    {result.uncertainty.margin})
                  </span>
                </div>
                <h2 className="text-xl font-semibold tracking-tight text-aegis-text md:text-2xl">
                  {result.primary_threat}
                </h2>
                <p className="text-sm leading-relaxed text-aegis-text">
                  {result.summary}
                </p>
                <p className="text-sm leading-relaxed text-aegis-secondary">
                  {result.plain_language_explanation}
                </p>
              </div>

              <div className="flex shrink-0 flex-col items-start gap-3 lg:items-end">
                <div className="flex items-baseline gap-1.5">
                  <span
                    className={`tabular font-mono text-4xl font-semibold ${meta.textClass}`}
                  >
                    {result.risk_score}
                  </span>
                  <span className="tabular text-sm text-aegis-muted">
                    / 100
                  </span>
                </div>
                <p className="tabular text-xs text-aegis-muted">
                  Heuristic range {result.uncertainty.confidence_low}–
                  {result.uncertainty.confidence_high}
                </p>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onExportProof(result)}
                    className="ui-btn-secondary"
                  >
                    <FileCheckIcon width={14} height={14} />
                    Sign proof
                  </button>
                  <button
                    type="button"
                    onClick={() => onSealToVault(formatVaultReport(result))}
                    className="ui-btn-primary"
                  >
                    Save to Vault
                    <ArrowRightIcon width={14} height={14} />
                  </button>
                </div>
                {(result.url_signals.length > 0 ||
                  (result.upi_signals && result.upi_signals.length > 0)) && (
                  <button
                    type="button"
                    onClick={() => void flagToCommunity()}
                    className="text-xs text-aegis-muted underline hover:text-aegis-gold-soft"
                  >
                    Report indicator to Community Lookup
                  </button>
                )}
              </div>
            </div>

            {/* Confidence interval bar */}
            <div className="mt-7">
              <div className="mb-1.5 flex justify-between text-xs text-aegis-muted">
                <span>Low signal</span>
                <span>Guarded</span>
                <span>Critical</span>
              </div>
              <div className="relative h-2.5 overflow-hidden rounded-full bg-aegis-well">
                <div
                  className="absolute top-0 h-full rounded-full bg-aegis-gold/25"
                  style={{
                    left: `${result.uncertainty.confidence_low}%`,
                    width: `${Math.max(2, result.uncertainty.confidence_high - result.uncertainty.confidence_low)}%`,
                  }}
                />
                <div
                  className={`absolute top-0 h-full w-1.5 rounded-full ${meta.barClass}`}
                  style={{ left: `calc(${result.risk_score}% - 3px)` }}
                />
              </div>
            </div>

            {/* Top-5 archetype breakdown as clean horizontal ledger rows */}
            {result.scam_archetypes && result.scam_archetypes.length > 0 && (
              <div className="mt-7 border-t border-aegis-border pt-6">
                <h3 className="mb-3 text-sm font-medium text-aegis-text">
                  Scam category scores
                </h3>
                <div className="grid gap-x-8 gap-y-3 md:grid-cols-2">
                  {result.scam_archetypes.map((arch) => (
                    <div key={arch.key} className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span
                          className={
                            arch.key === result.primary_archetype &&
                            arch.score >= 18
                              ? "font-medium text-aegis-gold-soft"
                              : "text-aegis-secondary"
                          }
                        >
                          {arch.label}
                        </span>
                        <span className="tabular font-mono text-aegis-text">
                          {arch.score}
                        </span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-aegis-well">
                        <div
                          className="h-full rounded-full bg-aegis-gold transition-all duration-200"
                          style={{ width: `${arch.score}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* UPI payment alert */}
          {result.upi_signals && result.upi_signals.length > 0 && (
            <section className="rounded-xl border border-red-500/35 bg-red-500/10 p-5">
              <div className="flex items-start gap-3">
                <ShieldAlertIcon
                  width={18}
                  height={18}
                  className="mt-0.5 shrink-0 text-red-700 dark:text-red-300"
                />
                <div className="flex-1 space-y-2">
                  <h3 className="text-sm font-semibold text-red-900 dark:text-red-100">
                    UPI payment intent detected
                  </h3>
                  <p className="text-xs leading-relaxed text-red-800 dark:text-red-100/85">
                    Entering a UPI PIN or scanning a payment QR always sends
                    money out — it is never required to receive a refund or
                    cashback.
                  </p>
                  <div className="grid gap-3 pt-1 md:grid-cols-2">
                    {result.upi_signals.map((u) => (
                      <div
                        key={u.raw}
                        className="rounded-lg border border-red-500/25 bg-aegis-well p-3 font-mono text-xs text-aegis-text"
                      >
                        <p>Payee: {u.payee_name ?? "—"}</p>
                        <p>UPI ID: {u.payee_address ?? "—"}</p>
                        <p className="tabular">
                          Amount: {u.amount ? `₹${u.amount}` : "Open"}
                        </p>
                        {u.note && <p>Note: {u.note}</p>}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* Highlighted message */}
          {scannedText.trim() && result.highlights.length > 0 && (
            <section className="ui-panel p-6">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-aegis-text">
                  Highlighted evidence
                </h3>
                <span className="text-xs text-aegis-muted">
                  Hover any marked phrase for details
                </span>
              </div>
              <p className="max-w-prose whitespace-pre-wrap rounded-lg border border-aegis-border bg-aegis-well p-4 text-sm leading-7 text-aegis-text">
                {renderHighlightedText(scannedText, result.highlights)}
              </p>
            </section>
          )}

          {/* Observed vs Uncertain — single flattened panel split by hairline */}
          <section className="ui-panel grid divide-y divide-aegis-border lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            <div className="p-6">
              <h3 className="text-sm font-semibold text-aegis-text">
                Observed signals ({groupedEvidence.observed.length})
              </h3>
              <ul className="mt-2.5 space-y-1 text-xs leading-relaxed text-aegis-secondary">
                {result.uncertainty.what_we_know.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <div className="mt-5 divide-y divide-aegis-border border-t border-aegis-border">
                {groupedEvidence.observed.length === 0 ? (
                  <p className="py-4 text-sm text-aegis-muted">
                    No concrete red flags matched.
                  </p>
                ) : (
                  groupedEvidence.observed.map((item) => (
                    <article key={item.id} className="space-y-1.5 py-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="text-sm font-medium text-aegis-text">
                          {item.title}
                        </h4>
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-medium capitalize ${severityPill(item.severity)}`}
                        >
                          {item.severity}
                        </span>
                      </div>
                      <p className="text-xs leading-relaxed text-aegis-secondary">
                        {item.detail}
                      </p>
                      {item.excerpt && (
                        <p className="truncate font-mono text-xs text-aegis-gold-soft">
                          {item.excerpt}
                        </p>
                      )}
                      <p className="text-[11px] text-aegis-muted">
                        {item.source}
                      </p>
                    </article>
                  ))
                )}
              </div>
            </div>

            <div className="p-6">
              <h3 className="text-sm font-semibold text-aegis-text">
                Uncertain &amp; unverified ({groupedEvidence.unverified.length})
              </h3>
              <ul className="mt-2.5 space-y-1 text-xs leading-relaxed text-aegis-secondary">
                {result.uncertainty.what_is_uncertain.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <div className="mt-5 divide-y divide-aegis-border border-t border-aegis-border">
                {groupedEvidence.unverified.map((item) => (
                  <article key={item.id} className="space-y-1.5 py-4">
                    <div className="flex items-center gap-2">
                      <HelpCircleIcon
                        width={14}
                        height={14}
                        className="shrink-0 text-sky-600 dark:text-sky-400"
                      />
                      <h4 className="text-sm font-medium text-sky-900 dark:text-sky-100">
                        {item.title}
                      </h4>
                    </div>
                    <p className="text-xs leading-relaxed text-aegis-secondary">
                      {item.detail}
                    </p>
                  </article>
                ))}
                {groupedEvidence.benign.map((item) => (
                  <article key={item.id} className="space-y-1.5 py-4">
                    <div className="flex items-center gap-2">
                      <CheckCircleIcon
                        width={14}
                        height={14}
                        className="shrink-0 text-emerald-700 dark:text-emerald-400"
                      />
                      <h4 className="text-sm font-medium text-emerald-800 dark:text-emerald-200">
                        {item.title}
                      </h4>
                    </div>
                    <p className="text-xs leading-relaxed text-aegis-secondary">
                      {item.detail}
                    </p>
                  </article>
                ))}
              </div>
              <div className="mt-4 border-t border-aegis-border pt-4">
                <p className="text-xs font-medium text-aegis-muted">
                  Method limitations
                </p>
                <ul className="mt-1.5 space-y-1 text-xs leading-relaxed text-aegis-muted">
                  {result.uncertainty.limitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              </div>
            </div>
          </section>

          {/* URL Anatomy X-Ray + Media Forensics */}
          {(result.url_signals.length > 0 || result.media_signal) && (
            <div className="grid gap-6 lg:grid-cols-2">
              {result.url_signals.length > 0 && (
                <section className="ui-panel p-6">
                  <h3 className="mb-4 text-sm font-semibold text-aegis-text">
                    Link anatomy
                  </h3>
                  <div className="divide-y divide-aegis-border">
                    {result.url_signals.map((u) => (
                      <UrlAnatomyXRay key={u.original} signal={u} />
                    ))}
                  </div>
                </section>
              )}

              {result.media_signal && (
                <section className="ui-panel p-6">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-aegis-text">
                      Media forensics
                    </h3>
                    {result.media_forensics.ela_preview_data_url && (
                      <button
                        type="button"
                        onClick={() => setShowEla((prev) => !prev)}
                        className="ui-btn-secondary py-1 text-xs"
                      >
                        {showEla ? "Show original" : "Show ELA map"}
                      </button>
                    )}
                  </div>
                  <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                    <div>
                      <dt className="text-aegis-muted">File</dt>
                      <dd className="truncate text-aegis-text">
                        {result.media_signal.file_name ?? "—"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-aegis-muted">MIME</dt>
                      <dd className="font-mono text-aegis-text">
                        {result.media_signal.detected_mime ?? "unknown"}
                        {result.media_signal.mime_mismatch ? " (mismatch)" : ""}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-aegis-muted">Dimensions</dt>
                      <dd className="tabular text-aegis-text">
                        {result.media_forensics.dimensions ??
                          (result.media_signal.width &&
                          result.media_signal.height
                            ? `${result.media_signal.width}×${result.media_signal.height}`
                            : "—")}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-aegis-muted">EXIF</dt>
                      <dd className="text-aegis-text">
                        {result.media_signal.has_exif ? "Present" : "Missing"}
                      </dd>
                    </div>
                  </dl>
                  {result.media_signal.sha3_256 && (
                    <p className="mt-3 truncate font-mono text-[11px] text-aegis-muted">
                      SHA3-256: {result.media_signal.sha3_256}
                    </p>
                  )}
                  {(showEla
                    ? result.media_forensics.ela_preview_data_url
                    : mediaFile?.dataUrl) && (
                    <div className="mt-4 overflow-hidden rounded-lg border border-aegis-border bg-black p-2">
                      <img
                        src={
                          showEla && result.media_forensics.ela_preview_data_url
                            ? result.media_forensics.ela_preview_data_url
                            : mediaFile?.dataUrl
                        }
                        alt={
                          showEla
                            ? "Error Level Analysis residual preview"
                            : "Uploaded image"
                        }
                        className="mx-auto max-h-56 object-contain"
                      />
                    </div>
                  )}
                  {result.media_forensics.ela_assessment && (
                    <p className="mt-3 text-xs leading-relaxed text-aegis-secondary">
                      {result.media_forensics.ela_assessment}
                    </p>
                  )}
                </section>
              )}
            </div>
          )}

          {/* Actionable next steps — clean checklist rows */}
          <section className="ui-panel p-6">
            <h3 className="text-sm font-semibold text-aegis-text">
              Next steps
            </h3>
            <div className="mt-3 divide-y divide-aegis-border border-t border-aegis-border">
              {result.next_steps.map((step) => {
                const checked = Boolean(checkedSteps[step.id]);
                return (
                  <label
                    key={step.id}
                    className="flex cursor-pointer items-start gap-3 py-3.5 transition hover:bg-aegis-panel-2"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setCheckedSteps((prev) => ({
                          ...prev,
                          [step.id]: !prev[step.id],
                        }))
                      }
                      className="mt-1 h-4 w-4 shrink-0 rounded accent-[#e8c15a]"
                    />
                    <div className="flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`text-sm font-medium ${
                            checked
                              ? "text-aegis-muted line-through"
                              : "text-aegis-text"
                          }`}
                        >
                          {step.title}
                        </span>
                        <span className="text-xs capitalize text-aegis-muted">
                          {step.priority}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-aegis-secondary">
                        {step.detail}
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
