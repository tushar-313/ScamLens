import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  formatVaultReport,
  trustApi,
  TrustApiError,
  type DemoSample,
  type Severity,
  type TextHighlight,
  type TrustAnalysisResult,
  type TrustStatus,
} from "../../services/trust";

interface Props {
  onSealToVault: (draft: { title: string; body: string }) => void;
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
        label: "CRITICAL RISK",
        barClass: "bg-red-500",
        badgeClass: "border-red-500/40 bg-red-500/15 text-red-300",
        textClass: "text-red-400",
      };
    case "elevated":
      return {
        label: "ELEVATED RISK",
        barClass: "bg-amber-500",
        badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
        textClass: "text-amber-400",
      };
    case "guarded":
      return {
        label: "GUARDED / MIXED",
        barClass: "bg-aegis-gold",
        badgeClass: "border-aegis-gold/40 bg-aegis-gold/15 text-aegis-gold-soft",
        textClass: "text-aegis-gold",
      };
    default:
      return {
        label: "LOW SIGNAL",
        barClass: "bg-emerald-500",
        badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
        textClass: "text-emerald-400",
      };
  }
}

function severityPill(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "border-red-500/40 bg-red-500/15 text-red-300";
    case "high":
      return "border-orange-500/40 bg-orange-500/15 text-orange-300";
    case "medium":
      return "border-aegis-gold/40 bg-aegis-gold/15 text-aegis-gold-soft";
    case "low":
      return "border-sky-500/35 bg-sky-500/15 text-sky-300";
    default:
      return "border-zinc-700 bg-zinc-800/80 text-zinc-300";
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
        ? "border-sky-400/60 bg-sky-500/20 text-sky-100"
        : h.severity === "critical" || h.severity === "high"
          ? "border-red-400/60 bg-red-500/20 text-red-100"
          : "border-aegis-gold/70 bg-aegis-gold/20 text-aegis-gold-soft";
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

export default function TrustAssistant({ onSealToVault, status }: Props) {
  const [samples, setSamples] = useState<DemoSample[]>([]);
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [mediaFile, setMediaFile] = useState<{
    name: string;
    mime: string;
    size: number;
    dataUrl: string;
  } | null>(null);
  const [result, setResult] = useState<TrustAnalysisResult | null>(null);
  const [scannedText, setScannedText] = useState("");
  const [error, setError] = useState("");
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
  const meta = result ? bandMeta(result.risk_band) : null;

  const groupedEvidence = useMemo(() => {
    if (!result) return { observed: [], unverified: [], benign: [] };
    return {
      observed: result.evidence.filter((e) => e.status === "observed"),
      unverified: result.evidence.filter((e) => e.status === "unverified"),
      benign: result.evidence.filter((e) => e.status === "benign"),
    };
  }, [result]);

  function loadSample(sample: DemoSample) {
    setText(sample.text);
    setUrl(sample.url);
    setMediaFile(null);
    setError("");
    setResult(null);
    setCheckedSteps({});
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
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
    reader.readAsDataURL(file);
  }

  async function runAnalysis(event: FormEvent) {
    event.preventDefault();
    if (!hasInput) return;
    setBusy(true);
    setError("");
    setShowEla(false);
    setCheckedSteps({});
    try {
      const response = await trustApi.analyze({
        text,
        url: url.trim() || undefined,
        media: mediaFile
          ? {
              base64_data: mediaFile.dataUrl,
              mime_type: mediaFile.mime,
              file_name: mediaFile.name,
            }
          : undefined,
      });
      setResult(response);
      setScannedText(text);
    } catch (err) {
      if (err instanceof TrustApiError) {
        setError(err.message);
      } else {
        setError("Could not reach the Trust Gateway API on port 3001.");
      }
    } finally {
      setBusy(false);
    }
  }

  function resetAll() {
    setText("");
    setUrl("");
    setMediaFile(null);
    setResult(null);
    setScannedText("");
    setError("");
    setCheckedSteps({});
    setShowEla(false);
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  return (
    <div className="space-y-8">
      {/* Hero strip matching pitch deck */}
      <section className="relative overflow-hidden rounded-xl border border-aegis-border bg-aegis-panel p-6 md:p-8">
        <div className="gold-bar absolute left-0 top-0 h-full w-1.5" />
        <div className="flex flex-col justify-between gap-6 md:flex-row md:items-end">
          <div className="max-w-2xl">
            <p className="font-mono text-xs uppercase tracking-[0.22em] text-aegis-gold">
              Layer 1 · Signal &amp; Evidence &nbsp;·&nbsp; Layer 2 · Trust Briefing
            </p>
            <h1 className="mt-3 text-3xl font-bold tracking-tight text-white md:text-4xl">
              Inspect scams, links &amp; altered media —{" "}
              <span className="text-aegis-gold">never a blind guess.</span>
            </h1>
            <p className="mt-3 text-sm leading-relaxed text-aegis-muted md:text-base">
              Instead of a blunt Safe/Unsafe alert, AEGIS shows highlighted evidence,
              calibrated uncertainty bounds separating observed red flags from unverified
              claims, and practical next steps — plus a Post-Quantum Vault to seal
              tamper-evident reports.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 font-mono text-[11px]">
            <span
              className={`rounded-full border px-3 py-1 ${
                status?.aiEngine.reachable
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/35 bg-amber-500/10 text-amber-300"
              }`}
            >
              AI Engine: {status?.aiEngine.reachable ? "ONLINE" : "CHECK PORT 8000"}
            </span>
            <span className="rounded-full border border-aegis-border bg-black/60 px-3 py-1 text-zinc-300">
              ELA Forensics: {status?.aiEngine.forensicsEnabled ? "READY" : "OFF"}
            </span>
            <span className="rounded-full border border-aegis-border bg-black/60 px-3 py-1 text-zinc-300">
              LLM: {status?.aiEngine.llmEnabled ? status.aiEngine.llmProvider?.toUpperCase() : "LOCAL MODE"}
            </span>
          </div>
        </div>
      </section>

      {/* Interactive Demo Samples */}
      {samples.length > 0 && (
        <section>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
              Quick Demo Samples
            </h2>
            <span className="text-xs text-aegis-muted">
              Click any sample to preload the analyzer
            </span>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {samples.map((sample) => (
              <button
                key={sample.id}
                type="button"
                onClick={() => loadSample(sample)}
                className="group rounded-lg border border-aegis-border bg-aegis-panel p-4 text-left transition hover:border-aegis-gold/60 hover:bg-aegis-panel-2"
              >
                <p className="font-mono text-[10px] uppercase tracking-widest text-aegis-gold">
                  {sample.kind}
                </p>
                <p className="mt-1.5 text-sm font-semibold text-white group-hover:text-aegis-gold-soft">
                  {sample.title}
                </p>
                <p className="mt-1 text-xs text-aegis-muted">{sample.description}</p>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Multi-format Input Form */}
      <form
        onSubmit={(event) => void runAnalysis(event)}
        className="rounded-xl border border-aegis-border bg-aegis-panel p-6"
      >
        <div className="grid gap-5 lg:grid-cols-3">
          <div className="space-y-4 lg:col-span-2">
            <label className="block">
              <span className="mb-1.5 block font-mono text-xs uppercase tracking-wider text-zinc-300">
                Message, Email, or Claim Text
              </span>
              <textarea
                rows={6}
                value={text}
                onChange={(event) => setText(event.target.value)}
                placeholder="Paste a suspicious SMS, email, WhatsApp forward, or factual claim to inspect..."
                className="w-full rounded-lg border border-aegis-border bg-black/70 px-3.5 py-3 text-sm text-white placeholder:text-zinc-600 focus:border-aegis-gold focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1.5 block font-mono text-xs uppercase tracking-wider text-zinc-300">
                Suspicious URL / Link (Optional)
              </span>
              <input
                type="text"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://example-login-verify.support/account"
                className="w-full rounded-lg border border-aegis-border bg-black/70 px-3.5 py-2.5 font-mono text-sm text-white placeholder:text-zinc-600 focus:border-aegis-gold focus:outline-none"
              />
            </label>
          </div>

          <div className="flex flex-col">
            <span className="mb-1.5 block font-mono text-xs uppercase tracking-wider text-zinc-300">
              Screenshot / Media Upload (Optional)
            </span>
            <label className="flex flex-1 cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-aegis-gold/35 bg-black/60 p-4 text-center transition hover:border-aegis-gold">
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
                    alt="Uploaded preview"
                    className="mx-auto max-h-36 rounded border border-aegis-border object-contain"
                  />
                  <p className="truncate font-mono text-xs text-aegis-gold-soft">
                    {mediaFile.name}
                  </p>
                  <p className="text-[11px] text-aegis-muted">
                    {(mediaFile.size / 1024).toFixed(1)} KB · Click to replace
                  </p>
                </div>
              ) : (
                <>
                  <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-full border border-aegis-gold/40 font-mono text-xs text-aegis-gold">
                    IMG
                  </div>
                  <p className="text-sm font-medium text-white">
                    Upload screenshot or photo
                  </p>
                  <p className="mt-1 text-xs text-aegis-muted">
                    PNG, JPEG, WebP, GIF · Max 5 MB
                  </p>
                  <p className="mt-2 font-mono text-[10px] text-zinc-500">
                    Runs magic-byte check, EXIF/AI markers &amp; ELA
                  </p>
                </>
              )}
            </label>
          </div>
        </div>

        {error && (
          <p
            role="alert"
            className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-sm text-red-300"
          >
            {error}
          </p>
        )}

        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-aegis-muted">
            Untrusted URLs are never blindly fetched from the server. Media is inspected
            in memory and not stored.
          </p>
          <div className="flex gap-3">
            <button
              type="button"
              onClick={resetAll}
              className="rounded-lg border border-aegis-border px-4 py-2.5 text-sm text-zinc-300 transition hover:border-zinc-500 hover:text-white"
            >
              Clear
            </button>
            <button
              type="submit"
              disabled={!hasInput || busy}
              className="gold-button rounded-lg px-6 py-2.5 text-sm font-bold tracking-wide transition disabled:cursor-not-allowed disabled:opacity-45"
            >
              {busy ? "Analyzing signals…" : "Analyze Trust Risk"}
            </button>
          </div>
        </div>
      </form>

      {/* Trust Briefing Results */}
      {result && meta && (
        <div className="space-y-6">
          {result.gateway.engineStatus === "degraded" && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
              <strong>Degraded mode:</strong> FastAPI AI engine was unreachable. Showing
              Node gateway URL &amp; metadata signals only.
            </div>
          )}

          {/* Risk Meter + Uncertainty Band */}
          <section className="rounded-xl border border-aegis-gold/30 bg-aegis-panel p-6">
            <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-start">
              <div className="max-w-2xl space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-3 py-0.5 font-mono text-xs font-semibold ${meta.badgeClass}`}
                  >
                    {meta.label}
                  </span>
                  <span className="rounded-full border border-aegis-border bg-black/60 px-3 py-0.5 font-mono text-xs text-zinc-300">
                    UNCERTAINTY: {result.uncertainty.level.toUpperCase()} (±
                    {result.uncertainty.margin})
                  </span>
                  <span className="font-mono text-xs text-aegis-muted">
                    {result.llm.used ? `LLM: ${result.llm.provider}` : "Local Deterministic Engine"}
                  </span>
                </div>
                <h2 className="text-2xl font-bold text-white">
                  {result.primary_threat}
                </h2>
                <p className="text-sm text-zinc-200">{result.summary}</p>
                <p className="text-sm leading-relaxed text-aegis-muted">
                  {result.plain_language_explanation}
                </p>
              </div>

              <div className="flex flex-col items-start gap-3 lg:items-end">
                <div className="flex items-baseline gap-2">
                  <span className={`font-mono text-5xl font-bold ${meta.textClass}`}>
                    {result.risk_score}
                  </span>
                  <span className="font-mono text-sm text-aegis-muted">/ 100</span>
                </div>
                <p className="font-mono text-xs text-aegis-gold-soft">
                  Calibrated range: {result.uncertainty.confidence_low}–
                  {result.uncertainty.confidence_high}
                </p>
                <button
                  type="button"
                  onClick={() => onSealToVault(formatVaultReport(result))}
                  className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase tracking-wider transition"
                >
                  Seal Report in PQC Vault →
                </button>
              </div>
            </div>

            {/* Confidence-band gauge */}
            <div className="mt-6">
              <div className="mb-1.5 flex justify-between font-mono text-[10px] uppercase tracking-wider text-aegis-muted">
                <span>0 · Low Signal</span>
                <span>50 · Ambiguous / Guarded</span>
                <span>100 · Critical Risk</span>
              </div>
              <div className="relative h-4 overflow-hidden rounded-full border border-aegis-border bg-black">
                {/* Uncertainty interval band */}
                <div
                  className="absolute top-0 h-full bg-aegis-gold/25"
                  style={{
                    left: `${result.uncertainty.confidence_low}%`,
                    width: `${Math.max(2, result.uncertainty.confidence_high - result.uncertainty.confidence_low)}%`,
                  }}
                  title={`Calibrated uncertainty interval: ${result.uncertainty.confidence_low}–${result.uncertainty.confidence_high}`}
                />
                {/* Point score marker */}
                <div
                  className={`absolute top-0 h-full w-1.5 ${meta.barClass}`}
                  style={{ left: `calc(${result.risk_score}% - 3px)` }}
                />
              </div>
            </div>

            {/* Signal breakdown mini bars */}
            <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {[
                ["Text / Scam", result.signal_breakdown.text_scam_score],
                ["URL / Domain", result.signal_breakdown.url_risk_score],
                ["Media / ELA", result.signal_breakdown.media_manipulation_score],
                ["Claim / Misinfo", result.signal_breakdown.misinformation_risk_score],
              ].map(([label, score]) => (
                <div
                  key={label as string}
                  className="rounded-lg border border-aegis-border bg-black/50 p-3"
                >
                  <div className="flex justify-between font-mono text-xs">
                    <span className="text-zinc-300">{label}</span>
                    <span className="text-aegis-gold">{score}/100</span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className="h-full rounded-full bg-aegis-gold"
                      style={{ width: `${score as number}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Inline highlighted text */}
          {scannedText.trim() && result.highlights.length > 0 && (
            <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
                  Inline Evidence Highlights
                </h3>
                <span className="text-xs text-aegis-muted">
                  Hover any highlighted phrase for explanation
                </span>
              </div>
              <p className="whitespace-pre-wrap rounded-lg border border-aegis-border bg-black/60 p-4 text-sm leading-7 text-zinc-200">
                {renderHighlightedText(scannedText, result.highlights)}
              </p>
            </section>
          )}

          {/* Observed vs Unverified split */}
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
              <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
                What the Signals Show ({groupedEvidence.observed.length} observed)
              </h3>
              <ul className="mt-3 space-y-2 text-xs text-zinc-300">
                {result.uncertainty.what_we_know.map((item) => (
                  <li key={item} className="flex gap-2">
                    <span className="text-aegis-gold">•</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
              <div className="mt-4 space-y-3">
                {groupedEvidence.observed.length === 0 ? (
                  <p className="rounded-lg border border-aegis-border bg-black/40 p-3 text-sm text-aegis-muted">
                    No concrete red flags matched the observed-signal rules.
                  </p>
                ) : (
                  groupedEvidence.observed.map((item) => (
                    <article
                      key={item.id}
                      className="rounded-lg border border-aegis-border bg-black/60 p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="text-sm font-semibold text-white">{item.title}</h4>
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${severityPill(item.severity)}`}
                        >
                          {item.severity}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-aegis-muted">
                        {item.detail}
                      </p>
                      {item.excerpt && (
                        <p className="mt-2 truncate rounded bg-zinc-900/90 px-2.5 py-1 font-mono text-[11px] text-aegis-gold-soft">
                          {item.excerpt}
                        </p>
                      )}
                      <p className="mt-2 font-mono text-[10px] text-zinc-500">
                        Source: {item.source}
                      </p>
                    </article>
                  ))
                )}
              </div>
            </section>

            <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
              <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-sky-300">
                What Remains Uncertain ({groupedEvidence.unverified.length} unverified)
              </h3>
              <ul className="mt-3 space-y-2 text-xs text-zinc-300">
                {result.uncertainty.what_is_uncertain.map((item) => (
                  <li key={item} className="flex gap-2">
                    <span className="text-sky-400">?</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
              <div className="mt-4 space-y-3">
                {groupedEvidence.unverified.map((item) => (
                  <article
                    key={item.id}
                    className="rounded-lg border border-sky-500/25 bg-sky-500/5 p-4"
                  >
                    <h4 className="text-sm font-semibold text-sky-100">{item.title}</h4>
                    <p className="mt-1.5 text-xs leading-relaxed text-zinc-300">
                      {item.detail}
                    </p>
                    <p className="mt-2 font-mono text-[10px] text-zinc-500">
                      Source: {item.source}
                    </p>
                  </article>
                ))}
                {groupedEvidence.benign.map((item) => (
                  <article
                    key={item.id}
                    className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-4"
                  >
                    <h4 className="text-sm font-semibold text-emerald-200">
                      {item.title}
                    </h4>
                    <p className="mt-1.5 text-xs text-zinc-300">{item.detail}</p>
                  </article>
                ))}
              </div>
              <div className="mt-4 rounded-lg border border-aegis-border bg-black/50 p-3">
                <p className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  Method Limitations
                </p>
                <ul className="mt-1.5 space-y-1 text-[11px] text-aegis-muted">
                  {result.uncertainty.limitations.map((lim) => (
                    <li key={lim}>• {lim}</li>
                  ))}
                </ul>
              </div>
            </section>
          </div>

          {/* URL & Media Forensic Cards */}
          {(result.url_signals.length > 0 || result.media_signal) && (
            <div className="grid gap-6 lg:grid-cols-2">
              {result.url_signals.length > 0 && (
                <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
                  <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
                    URL &amp; Domain Forensics (Defanged)
                  </h3>
                  <div className="mt-4 space-y-3">
                    {result.url_signals.map((u) => (
                      <div
                        key={u.original}
                        className="rounded-lg border border-aegis-border bg-black/60 p-4 font-mono text-xs"
                      >
                        <p className="break-all text-aegis-gold-soft">{u.defanged}</p>
                        <div className="mt-2 grid grid-cols-2 gap-y-1 text-[11px] text-aegis-muted">
                          <span>Host: {u.host || "—"}</span>
                          <span>Scheme: {u.scheme || "—"}</span>
                          <span>TLD: {u.tld ? `.${u.tld}` : "—"}</span>
                          <span>
                            RDAP Age:{" "}
                            {u.domain_age_days !== null
                              ? `${u.domain_age_days} days`
                              : u.rdap_status}
                          </span>
                        </div>
                        {u.flags.length > 0 && (
                          <div className="mt-2.5 flex flex-wrap gap-1.5">
                            {u.flags.map((flag) => (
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
                    ))}
                  </div>
                </section>
              )}

              {result.media_signal && (
                <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
                      Media Metadata &amp; ELA Forensics
                    </h3>
                    {result.media_forensics.ela_preview_data_url && (
                      <button
                        type="button"
                        onClick={() => setShowEla((prev) => !prev)}
                        className="rounded border border-aegis-gold/40 px-2.5 py-1 font-mono text-[10px] text-aegis-gold hover:bg-aegis-gold/10"
                      >
                        {showEla ? "Show Original" : "View ELA Heatmap"}
                      </button>
                    )}
                  </div>
                  <div className="mt-4 grid gap-2 font-mono text-[11px] text-zinc-300 sm:grid-cols-2">
                    <span>File: {result.media_signal.file_name ?? "—"}</span>
                    <span>
                      MIME: {result.media_signal.detected_mime ?? "unknown"}
                      {result.media_signal.mime_mismatch ? " (MISMATCH!)" : ""}
                    </span>
                    <span>
                      Dimensions:{" "}
                      {result.media_forensics.dimensions ??
                        (result.media_signal.width && result.media_signal.height
                          ? `${result.media_signal.width}×${result.media_signal.height}`
                          : "—")}
                    </span>
                    <span>
                      EXIF: {result.media_signal.has_exif ? "Present" : "Missing"}
                    </span>
                  </div>
                  {result.media_signal.sha3_256 && (
                    <p className="mt-2 truncate font-mono text-[10px] text-zinc-500">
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
                        alt={showEla ? "Error Level Analysis heatmap" : "Uploaded image"}
                        className="mx-auto max-h-56 object-contain"
                      />
                      <p className="mt-2 text-center font-mono text-[10px] text-aegis-muted">
                        {showEla
                          ? "ELA residual map — brighter areas differ more under JPEG re-compression."
                          : "Original uploaded media"}
                      </p>
                    </div>
                  )}
                  {result.media_forensics.ela_assessment && (
                    <p className="mt-3 text-xs leading-relaxed text-aegis-muted">
                      {result.media_forensics.ela_assessment}
                    </p>
                  )}
                </section>
              )}
            </div>
          )}

          {/* Actionable Next-Steps Playbook */}
          <section className="rounded-xl border border-aegis-border bg-aegis-panel p-6">
            <h3 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
              Actionable Next-Steps Playbook
            </h3>
            <div className="mt-4 grid gap-3 md:grid-cols-2">
              {result.next_steps.map((step) => {
                const checked = Boolean(checkedSteps[step.id]);
                return (
                  <label
                    key={step.id}
                    className={`flex cursor-pointer gap-3 rounded-lg border p-4 transition ${
                      checked
                        ? "border-emerald-500/40 bg-emerald-500/10"
                        : "border-aegis-border bg-black/55 hover:border-aegis-gold/40"
                    }`}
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
                      className="mt-1 accent-amber-400"
                    />
                    <div>
                      <span className="font-mono text-[10px] uppercase tracking-widest text-aegis-gold">
                        {step.priority}
                      </span>
                      <p
                        className={`text-sm font-semibold ${
                          checked ? "text-emerald-200 line-through" : "text-white"
                        }`}
                      >
                        {step.title}
                      </p>
                      <p className="mt-1 text-xs text-aegis-muted">{step.detail}</p>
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
