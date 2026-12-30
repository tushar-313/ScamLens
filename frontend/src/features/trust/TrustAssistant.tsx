import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import AddToChromeButton from "../../components/AddToChromeButton";
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  ChevronDownIcon,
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

function guideMeta(band: TrustAnalysisResult["risk_band"]): {
  headline: string;
  advice: string;
  pill: string;
  image: string;
  imageAlt: string;
  badgeClass: string;
  textClass: string;
  barClass: string;
} {
  switch (band) {
    case "critical":
      return {
        headline: "Stop — this looks like a scam.",
        advice:
          "Do not click any link, send money, or share an OTP, PIN, or bank details.",
        pill: "High risk",
        image: "/guides/guide-danger.webp",
        imageAlt: "Friendly shield guide holding up a calm stop gesture",
        badgeClass: "border-red-500/35 bg-red-500/12 text-red-700 dark:text-red-300",
        textClass: "text-red-600 dark:text-red-400",
        barClass: "bg-red-500",
      };
    case "elevated":
      return {
        headline: "Hold on — there are clear warning signs.",
        advice:
          "Pause before replying. Check this directly with the real company or bank app first.",
        pill: "Likely risky",
        image: "/guides/guide-danger.webp",
        imageAlt: "Friendly shield guide holding up a calm stop gesture",
        badgeClass:
          "border-amber-500/35 bg-amber-500/12 text-amber-700 dark:text-amber-300",
        textClass: "text-amber-700 dark:text-amber-400",
        barClass: "bg-amber-500",
      };
    case "guarded":
      return {
        headline: "Be careful — double-check this first.",
        advice:
          "A few details look unusual or unverified. Confirm with someone you trust before acting.",
        pill: "Unsure / careful",
        image: "/guides/guide-caution.webp",
        imageAlt: "Friendly shield guide inspecting closely with a magnifying glass",
        badgeClass: "border-aegis-gold/35 bg-aegis-gold/12 text-aegis-gold-soft",
        textClass: "text-aegis-gold",
        barClass: "bg-aegis-gold",
      };
    default:
      return {
        headline: "No obvious scam signs found.",
        advice:
          "Still take a quick moment to double-check before sending money or sharing private info.",
        pill: "Low signal",
        image: "/guides/guide-safe.webp",
        imageAlt: "Friendly shield guide giving a calm thumbs up",
        badgeClass:
          "border-emerald-500/35 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
        textClass: "text-emerald-700 dark:text-emerald-400",
        barClass: "bg-emerald-500",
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

function friendlyBullet(title: string): string {
  return title
    .replace("cue (BEC)", "warning sign")
    .replace("cue", "sign")
    .replace("Internationalized / Punycode host (homograph risk)", "Link uses look-alike foreign letters")
    .replace("Deceptive `@` authority syntax in URL", "Link uses '@' to hide the real website")
    .replace("Direct IP address instead of domain name", "Link uses raw numbers instead of a real site name")
    .replace("High-risk lure keyword(s) in untrusted domain", "Unknown website name uses prize, refund, or login words")
    .replace("High-abuse top-level domain", "Unusual website ending often used in scams")
    .replace("UPI payment request detected (quishing risk)", "This QR/link asks you to pay money — not receive it")
    .replace("Off-platform / remote-access lure", "Tries to move you to WhatsApp/Telegram or a remote-control app")
    .replace("Sensitive credential / OTP request", "Asks for a secret code, OTP, PIN, or password")
    .replace("Unsolicited prize / lucky-draw lure", "Claims you won a prize or asks for bank details")
    .replace("Unsolicited hiring / no-experience WFH lure", "Promises an easy work-from-home job out of the blue")
    .replace("Easy remote-task / daily-pay bait", "Offers unrealistic daily pay for simple likes or ratings");
}

export default function TrustAssistant({
  onSealToVault,
  onExportProof,
}: Props) {
  const [samples, setSamples] = useState<DemoSample[]>([]);
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [showQr, setShowQr] = useState(false);
  const [showTechnical, setShowTechnical] = useState(false);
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
  const guide = result ? guideMeta(result.risk_band) : null;

  const groupedEvidence = useMemo(() => {
    if (!result) return { observed: [], unverified: [], benign: [] };
    return {
      observed: result.evidence.filter((e) => e.status === "observed"),
      unverified: result.evidence.filter((e) => e.status === "unverified"),
      benign: result.evidence.filter((e) => e.status === "benign"),
    };
  }, [result]);

  const plainReasons = useMemo(() => {
    if (!result) return [];
    const primary = [
      ...groupedEvidence.observed,
      ...groupedEvidence.unverified.filter((e) => e.severity !== "info"),
    ];
    return primary.slice(0, 4).map((item) => ({
      id: item.id,
      title: friendlyBullet(item.title),
      excerpt: item.excerpt,
      severity: item.severity,
    }));
  }, [result, groupedEvidence]);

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
    setShowTechnical(false);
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
    setShowTechnical(false);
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
        `Thanks! Reported ${rec.defangedIndicator} so others stay safe (${rec.reportCount} total).`,
      );
    } catch {
      setReportNotice("Could not submit report right now.");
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
    setShowTechnical(false);
    setCheckedSteps({});
    setShowEla(false);
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  return (
    <div className="space-y-8">
      {/* Friendly plain-English header */}
      <header className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div className="max-w-2xl space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
            Is this message or link safe?
          </h1>
          <p className="text-sm leading-relaxed text-aegis-secondary">
            Paste a sketchy SMS, link, job offer, QR code, or screenshot. We’ll
            tell you in plain English what looks off and what to do next.
          </p>
        </div>
        <AddToChromeButton />
      </header>

      {/* Simple input panel */}
      <form
        onSubmit={(event) => void runAnalysis(event)}
        className="ui-panel space-y-5 p-6"
      >
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="space-y-4 lg:col-span-2">
            <div>
              <label htmlFor="scan-text" className="ui-label">
                Paste the message you received
              </label>
              <textarea
                id="scan-text"
                rows={4}
                value={text}
                onChange={(event) => setText(event.target.value)}
                placeholder="Example: Congrats! You won ₹25 lakh, share your bank details…"
                className="ui-input px-3.5 py-2.5"
              />
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="scan-url" className="ui-label mb-0">
                  Website link or UPI QR{" "}
                  <span className="font-normal text-aegis-muted">(optional)</span>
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
                placeholder="https://example.com  or  upi://pay?pa=…"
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
                    {(mediaFile.size / 1024).toFixed(1)} KB · Click to change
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
                    PNG, JPEG, WebP or GIF · max 5 MB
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
                <span className="text-xs text-aegis-muted">Try an example:</span>
                {samples.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => loadSample(sample)}
                    className="cursor-pointer rounded-md border border-aegis-border bg-aegis-well px-2.5 py-1 text-xs text-aegis-secondary transition hover:border-aegis-border-strong hover:text-aegis-text"
                  >
                    {sample.title}
                  </button>
                ))}
              </>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            {hasInput && (
              <button
                type="button"
                onClick={resetAll}
                className="ui-btn-ghost"
              >
                Clear
              </button>
            )}
            <button
              type="submit"
              disabled={!hasInput || busy}
              className="ui-btn-primary"
            >
              <ScanIcon width={15} height={15} />
              {busy ? "Checking…" : "Run inspection"}
            </button>
          </div>
        </div>
      </form>

      {/* Friendly guided result view */}
      {result && guide && (
        <div className="space-y-6">
          {result.gateway.engineStatus === "degraded" && (
            <div className="flex items-center gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
              <AlertTriangleIcon width={16} height={16} className="shrink-0" />
              <span>
                Our deep checker is offline right now — we could only check the
                basic link and file details.
              </span>
            </div>
          )}

          {matchedCommunity.length > 0 && (
            <div className="flex items-start gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-800 dark:text-red-200">
              <ShieldAlertIcon width={18} height={18} className="mt-0.5 shrink-0" />
              <div className="space-y-0.5">
                <p className="font-semibold text-red-900 dark:text-red-100">
                  Other users have already reported this
                </p>
                {matchedCommunity.map((m) => (
                  <p key={m.sha3Hash} className="text-xs">
                    <code className="font-mono">
                      {m.record?.defangedIndicator}
                    </code>{" "}
                    — {m.record?.reportCount} report(s).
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

          {/* Hero verdict with Aegis Buddy cartoon guide */}
          <section className="ui-panel p-6 md:p-8">
            <div className="flex flex-col items-center gap-6 md:flex-row md:items-center">
              <div className="shrink-0 rounded-2xl border border-aegis-border bg-white p-2 shadow-sm">
                <img
                  src={guide.image}
                  alt={guide.imageAlt}
                  className="h-32 w-32 object-contain md:h-36 md:w-36"
                />
              </div>

              <div className="flex-1 space-y-2.5 text-center md:text-left">
                <div className="flex flex-wrap items-center justify-center gap-2 md:justify-start">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${guide.badgeClass}`}
                  >
                    {guide.pill}
                  </span>
                  {result.primary_archetype && (
                    <span className="ui-pill">{result.primary_threat}</span>
                  )}
                </div>

                <h2 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-[26px]">
                  {guide.headline}
                </h2>
                <p className="max-w-xl text-sm leading-relaxed text-aegis-secondary md:text-[15px]">
                  {guide.advice}
                </p>

                <div className="flex flex-wrap items-center justify-center gap-2 pt-2 md:justify-start">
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
              </div>

              <div className="flex shrink-0 flex-col items-center md:items-end">
                <div className="flex items-baseline gap-1">
                  <span
                    className={`tabular font-mono text-4xl font-semibold ${guide.textClass}`}
                  >
                    {result.risk_score}
                  </span>
                  <span className="tabular text-sm text-aegis-muted">/ 100</span>
                </div>
                <p className="tabular mt-0.5 text-xs text-aegis-muted">
                  Heuristic range {result.uncertainty.confidence_low}–
                  {result.uncertainty.confidence_high}
                </p>
                <div className="relative mt-2.5 h-2 w-32 overflow-hidden rounded-full bg-aegis-well">
                  <div
                    className="absolute top-0 h-full rounded-full bg-aegis-gold/30"
                    style={{
                      left: `${result.uncertainty.confidence_low}%`,
                      width: `${Math.max(4, result.uncertainty.confidence_high - result.uncertainty.confidence_low)}%`,
                    }}
                  />
                  <div
                    className={`absolute top-0 h-full w-1.5 rounded-full ${guide.barClass}`}
                    style={{ left: `calc(${result.risk_score}% - 3px)` }}
                  />
                </div>
              </div>
            </div>
          </section>

          {/* UPI golden rule alert — plain and impossible to miss */}
          {result.upi_signals && result.upi_signals.length > 0 && (
            <section className="rounded-xl border border-red-500/35 bg-red-500/10 p-5">
              <div className="flex items-start gap-3">
                <ShieldAlertIcon
                  width={18}
                  height={18}
                  className="mt-0.5 shrink-0 text-red-700 dark:text-red-300"
                />
                <div className="space-y-1">
                  <h3 className="text-sm font-semibold text-red-900 dark:text-red-100">
                    Golden rule: never enter your UPI PIN to receive money
                  </h3>
                  <p className="text-xs leading-relaxed text-red-800 dark:text-red-100/85">
                    This QR/link tries to send money out
                    {result.upi_signals[0]?.amount
                      ? ` (₹${result.upi_signals[0].amount})`
                      : ""}{" "}
                    to{" "}
                    <code className="font-mono font-semibold">
                      {result.upi_signals[0]?.payee_address ?? "an unknown account"}
                    </code>
                    . Refunds and cashback never ask you to scan a QR code.
                  </p>
                </div>
              </div>
            </section>
          )}

          {/* Side-by-side simple guidance: Why + What to do now */}
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="ui-panel p-6">
              <h3 className="text-base font-semibold text-aegis-text">
                What stood out
              </h3>
              {plainReasons.length === 0 ? (
                <p className="mt-3 text-sm leading-relaxed text-aegis-secondary">
                  Nothing strongly suspicious showed up in our checks. If this
                  came from a stranger asking for money, logins, or favors,
                  still verify it using an official number or app.
                </p>
              ) : (
                <ul className="mt-4 divide-y divide-aegis-border">
                  {plainReasons.map((reason) => (
                    <li key={reason.id} className="space-y-1 py-3 first:pt-0 last:pb-0">
                      <div className="flex items-start justify-between gap-3">
                        <span className="text-sm font-medium text-aegis-text">
                          {reason.title}
                        </span>
                        <span
                          className={`shrink-0 rounded border px-2 py-0.5 text-[11px] font-medium capitalize ${severityPill(reason.severity)}`}
                        >
                          {reason.severity}
                        </span>
                      </div>
                      {reason.excerpt && (
                        <p className="truncate font-mono text-xs text-aegis-muted">
                          “{reason.excerpt}”
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              )}

              {(result.url_signals.length > 0 ||
                (result.upi_signals && result.upi_signals.length > 0)) && (
                <button
                  type="button"
                  onClick={() => void flagToCommunity()}
                  className="mt-5 cursor-pointer text-xs font-medium text-aegis-gold underline hover:text-aegis-gold-soft"
                >
                  Warn others — report this link or UPI ID
                </button>
              )}
            </section>

            <section className="ui-panel p-6">
              <h3 className="text-base font-semibold text-aegis-text">
                What to do now
              </h3>
              <div className="mt-3 divide-y divide-aegis-border">
                {result.next_steps.slice(0, 4).map((step) => {
                  const checked = Boolean(checkedSteps[step.id]);
                  return (
                    <label
                      key={step.id}
                      className="flex cursor-pointer items-start gap-3 py-3 first:pt-0 last:pb-0"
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
                      <div>
                        <p
                          className={`text-sm font-medium ${
                            checked
                              ? "text-aegis-muted line-through"
                              : "text-aegis-text"
                          }`}
                        >
                          {step.title}
                        </p>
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

          {/* Highlighted message */}
          {scannedText.trim() && result.highlights.length > 0 && (
            <section className="ui-panel p-6">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-aegis-text">
                  Words to watch out for
                </h3>
                <span className="text-xs text-aegis-muted">
                  Hover any highlighted part for why
                </span>
              </div>
              <p className="max-w-prose whitespace-pre-wrap rounded-lg border border-aegis-border bg-aegis-well p-4 text-sm leading-7 text-aegis-text">
                {renderHighlightedText(scannedText, result.highlights)}
              </p>
            </section>
          )}

          {/* Progressive disclosure: full technical forensics */}
          <div className="ui-panel overflow-hidden">
            <button
              type="button"
              onClick={() => setShowTechnical((prev) => !prev)}
              aria-expanded={showTechnical}
              className="flex w-full cursor-pointer items-center justify-between gap-3 px-6 py-4 text-left transition hover:bg-aegis-panel-2"
            >
              <div>
                <p className="text-sm font-semibold text-aegis-text">
                  {showTechnical
                    ? "Hide technical details"
                    : "Show technical details"}
                </p>
                <p className="text-xs text-aegis-muted">
                  Scam category scores, link breakdown, photo checks, and scan
                  limitations
                </p>
              </div>
              <ChevronDownIcon
                width={18}
                height={18}
                className={`shrink-0 text-aegis-muted transition-transform duration-200 ${
                  showTechnical ? "rotate-180" : ""
                }`}
              />
            </button>

            {showTechnical && (
              <div className="space-y-6 border-t border-aegis-border p-6">
                {result.scam_archetypes && result.scam_archetypes.length > 0 && (
                  <div className="space-y-3">
                    <h4 className="text-sm font-semibold text-aegis-text">
                      Scam category scores
                    </h4>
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
                              className="h-full rounded-full bg-aegis-gold"
                              style={{ width: `${arch.score}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {result.url_signals.length > 0 && (
                  <div className="border-t border-aegis-border pt-6">
                    <h4 className="mb-3 text-sm font-semibold text-aegis-text">
                      Link anatomy
                    </h4>
                    <div className="divide-y divide-aegis-border">
                      {result.url_signals.map((u) => (
                        <UrlAnatomyXRay key={u.original} signal={u} />
                      ))}
                    </div>
                  </div>
                )}

                {result.media_signal && (
                  <div className="border-t border-aegis-border pt-6">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-sm font-semibold text-aegis-text">
                        Photo &amp; metadata check
                      </h4>
                      {result.media_forensics.ela_preview_data_url && (
                        <button
                          type="button"
                          onClick={() => setShowEla((prev) => !prev)}
                          className="ui-btn-secondary py-1 text-xs"
                        >
                          {showEla ? "Show original" : "Show edit heatmap"}
                        </button>
                      )}
                    </div>
                    <dl className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                      <div>
                        <dt className="text-aegis-muted">File</dt>
                        <dd className="truncate text-aegis-text">
                          {result.media_signal.file_name ?? "—"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-aegis-muted">Type</dt>
                        <dd className="font-mono text-aegis-text">
                          {result.media_signal.detected_mime ?? "unknown"}
                          {result.media_signal.mime_mismatch ? " (mismatch)" : ""}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-aegis-muted">Size</dt>
                        <dd className="tabular text-aegis-text">
                          {result.media_forensics.dimensions ?? "—"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-aegis-muted">Camera info</dt>
                        <dd className="text-aegis-text">
                          {result.media_signal.has_exif ? "Present" : "Missing"}
                        </dd>
                      </div>
                    </dl>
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
                      <p className="mt-3 text-xs text-aegis-secondary">
                        {result.media_forensics.ela_assessment}
                      </p>
                    )}
                  </div>
                )}

                <div className="grid gap-6 border-t border-aegis-border pt-6 md:grid-cols-2">
                  <div>
                    <h4 className="text-sm font-semibold text-aegis-text">
                      All observed signals ({groupedEvidence.observed.length})
                    </h4>
                    <div className="mt-3 space-y-2.5 text-xs">
                      {groupedEvidence.observed.map((item) => (
                        <div key={item.id} className="space-y-0.5">
                          <p className="font-medium text-aegis-text">
                            {item.title}
                          </p>
                          <p className="text-aegis-secondary">{item.detail}</p>
                        </div>
                      ))}
                      {groupedEvidence.observed.length === 0 && (
                        <p className="text-aegis-muted">None matched.</p>
                      )}
                    </div>
                  </div>

                  <div>
                    <h4 className="text-sm font-semibold text-aegis-text">
                      Uncertain cues &amp; limits ({groupedEvidence.unverified.length})
                    </h4>
                    <div className="mt-3 space-y-2.5 text-xs">
                      {groupedEvidence.unverified.map((item) => (
                        <div key={item.id} className="flex gap-2">
                          <HelpCircleIcon
                            width={14}
                            height={14}
                            className="mt-0.5 shrink-0 text-sky-600 dark:text-sky-400"
                          />
                          <div>
                            <p className="font-medium text-aegis-text">
                              {item.title}
                            </p>
                            <p className="text-aegis-secondary">{item.detail}</p>
                          </div>
                        </div>
                      ))}
                      <ul className="space-y-1 border-t border-aegis-border pt-3 text-aegis-muted">
                        {result.uncertainty.limitations.map((lim) => (
                          <li key={lim}>{lim}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
