import { useState } from "react";
import {
  ArrowRightIcon,
  CheckCircleIcon,
  DownloadIcon,
  ShieldAlertIcon,
} from "../../components/Icons";

interface Props {
  onSaveToVault: (draft: { title: string; body: string }) => void;
}

const INCIDENT_TYPES = [
  "Account hacked or locked out",
  "Impersonation or fake profile",
  "Online harassment, bullying, or cyberstalking",
  "Blackmail, extortion, or threats",
  "Altered photo, deepfake, or misused image",
  "Identity theft or misused personal documents",
  "Data leak or privacy breach",
  "Suspicious link, QR code, or message",
  "Financial scam or unauthorized payment",
  "Fake job, offer, or online store",
  "Other online safety incident",
];

const EVIDENCE_CHECKLIST = [
  "Screenshots of messages, posts, comments, or emails",
  "Profile links, usernames, phone numbers, or email addresses involved",
  "Date and approximate time each incident happened",
  "Original untouched photos, videos, or files (if manipulated or misused)",
  "Payment receipt or bank reference ID (only if money was involved)",
];

const AFTER_STEPS = [
  {
    title: "Save evidence before blocking or deleting",
    detail:
      "Take clear screenshots showing usernames, dates, and full messages. Blocking too early can hide details you may need for a report.",
  },
  {
    title: "Secure your accounts & privacy",
    detail:
      "Change passwords from a clean device, turn on two-step sign-in, review logged-in devices, and tighten privacy settings.",
  },
  {
    title: "Report on the platform and tell someone you trust",
    detail:
      "Use the app’s built-in abuse/impersonation report tools, and don’t handle threats, blackmail, or stalking alone.",
  },
  {
    title: "If money or cards were exposed",
    detail:
      "Call your bank using the official number on your card or app right away to freeze payments, and ignore anyone charging a fee to 'recover' funds.",
  },
];

export default function ReportCrimePage({ onSaveToVault }: Props) {
  const [incidentType, setIncidentType] = useState(INCIDENT_TYPES[0]!);
  const [when, setWhen] = useState("");
  const [impact, setImpact] = useState("");
  const [sender, setSender] = useState("");
  const [referenceId, setReferenceId] = useState("");
  const [details, setDetails] = useState("");
  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [copied, setCopied] = useState(false);

  function buildSummary(): string {
    const lines = [
      "CYBERCRIME / ONLINE SAFETY REPORT SUMMARY",
      `Prepared: ${new Date().toLocaleString()}`,
      "",
      `Incident type: ${incidentType}`,
      `When it happened: ${when.trim() || "Not specified"}`,
      `Impact or loss: ${impact.trim() || "Not specified"}`,
      `Account, phone, email, or link involved: ${sender.trim() || "Not specified"}`,
      `Case / Platform / Transaction Ref (optional): ${referenceId.trim() || "Not specified"}`,
      "",
      "What happened:",
      details.trim() || "(Add a brief description here)",
      "",
      "Evidence ready:",
      ...EVIDENCE_CHECKLIST.map(
        (item, idx) => `${checked[idx] ? "[x]" : "[ ]"} ${item}`,
      ),
    ];
    return lines.join("\n");
  }

  async function copySummary() {
    try {
      await navigator.clipboard.writeText(buildSummary());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  function downloadSummary() {
    const blob = new Blob([buildSummary()], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cybercrime-report-summary.txt";
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-8">
      <header className="max-w-2xl space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
          Report a cybercrime or online threat
        </h1>
        <p className="text-sm leading-relaxed text-aegis-secondary">
          Whether it involves a hacked account, impersonation, harassment,
          altered photos, identity theft, or fraud — organize the facts
          privately here and take them straight to official authorities.
        </p>
      </header>

      {/* Immediate help banner */}
      <section className="rounded-xl border border-red-500/35 bg-red-500/10 p-6">
        <div className="flex flex-col justify-between gap-5 md:flex-row md:items-center">
          <div className="flex items-start gap-3.5">
            <ShieldAlertIcon
              width={20}
              height={20}
              className="mt-0.5 shrink-0 text-red-700 dark:text-red-300"
            />
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-red-900 dark:text-red-100">
                Need urgent help right now?
              </h2>
              <p className="max-w-xl text-sm leading-relaxed text-red-800 dark:text-red-100/85">
                If you face immediate danger, contact local emergency services
                first. For cybercrime — including harassment, hacked accounts,
                blackmail, misused images, or fraud — call{" "}
                <strong className="tabular">1930</strong> (India) or report
                online at{" "}
                <strong>cybercrime.gov.in</strong>. Outside India, contact your
                local cybercrime agency.
              </p>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap gap-2.5">
            <a href="tel:1930" className="ui-btn-primary">
              Call 1930
            </a>
            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noreferrer"
              className="ui-btn-secondary"
            >
              cybercrime.gov.in
              <ArrowRightIcon width={14} height={14} />
            </a>
          </div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Private report builder */}
        <section className="ui-panel space-y-4 p-6 lg:col-span-7">
          <div>
            <h2 className="text-base font-semibold text-aegis-text">
              Prepare your report summary
            </h2>
            <p className="mt-1 text-xs text-aegis-muted">
              Stays strictly on your device — nothing is submitted automatically.
              Copy or download it when filing your official complaint.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label htmlFor="report-type" className="ui-label">
                Type of incident
              </label>
              <select
                id="report-type"
                value={incidentType}
                onChange={(e) => setIncidentType(e.target.value)}
                className="ui-input px-3 py-2 text-sm"
              >
                {INCIDENT_TYPES.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="report-when" className="ui-label">
                Date &amp; time{" "}
                <span className="font-normal text-aegis-muted">(optional)</span>
              </label>
              <input
                id="report-when"
                value={when}
                onChange={(e) => setWhen(e.target.value)}
                placeholder="e.g. Today, around 2:15 PM"
                className="ui-input px-3 py-2"
              />
            </div>

            <div>
              <label htmlFor="report-impact" className="ui-label">
                Impact or loss{" "}
                <span className="font-normal text-aegis-muted">(optional)</span>
              </label>
              <input
                id="report-impact"
                value={impact}
                onChange={(e) => setImpact(e.target.value)}
                placeholder="e.g. Locked account, fake profile, etc."
                className="ui-input px-3 py-2"
              />
            </div>

            <div>
              <label htmlFor="report-sender" className="ui-label">
                Account, phone, email, or link
              </label>
              <input
                id="report-sender"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="Handle, profile link, or contact"
                className="ui-input px-3 py-2"
              />
            </div>

            <div>
              <label htmlFor="report-ref" className="ui-label">
                Reference / ticket / payment ID{" "}
                <span className="font-normal text-aegis-muted">(optional)</span>
              </label>
              <input
                id="report-ref"
                value={referenceId}
                onChange={(e) => setReferenceId(e.target.value)}
                placeholder="Platform report or transaction ID"
                className="ui-input px-3 py-2"
              />
            </div>

            <div className="sm:col-span-2">
              <label htmlFor="report-details" className="ui-label">
                Briefly describe what happened
              </label>
              <textarea
                id="report-details"
                rows={4}
                value={details}
                onChange={(e) => setDetails(e.target.value)}
                placeholder="Example: Someone created a fake profile using my photos and started messaging my contacts…"
                className="ui-input px-3 py-2.5"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5 border-t border-aegis-border pt-4">
            <button
              type="button"
              onClick={() => void copySummary()}
              className="ui-btn-primary"
            >
              {copied ? (
                <>
                  <CheckCircleIcon width={15} height={15} />
                  Copied summary
                </>
              ) : (
                "Copy summary"
              )}
            </button>
            <button
              type="button"
              onClick={downloadSummary}
              className="ui-btn-secondary"
            >
              <DownloadIcon width={14} height={14} />
              Download (.txt)
            </button>
            <button
              type="button"
              onClick={() =>
                onSaveToVault({
                  title: `Report: ${incidentType}`.slice(0, 80),
                  body: buildSummary(),
                })
              }
              className="ui-btn-ghost"
            >
              Save to Private Vault
              <ArrowRightIcon width={14} height={14} />
            </button>
          </div>
        </section>

        {/* Right column: checklist + next steps */}
        <div className="space-y-6 lg:col-span-5">
          <section className="ui-panel p-6">
            <h2 className="text-base font-semibold text-aegis-text">
              Evidence to keep ready
            </h2>
            <div className="mt-3 divide-y divide-aegis-border">
              {EVIDENCE_CHECKLIST.map((item, idx) => (
                <label
                  key={item}
                  className="flex cursor-pointer items-start gap-3 py-3 first:pt-0 last:pb-0"
                >
                  <input
                    type="checkbox"
                    checked={Boolean(checked[idx])}
                    onChange={() =>
                      setChecked((prev) => ({ ...prev, [idx]: !prev[idx] }))
                    }
                    className="mt-1 h-4 w-4 shrink-0 rounded accent-[#e8c15a]"
                  />
                  <span
                    className={`text-sm ${
                      checked[idx]
                        ? "text-aegis-muted line-through"
                        : "text-aegis-text"
                    }`}
                  >
                    {item}
                  </span>
                </label>
              ))}
            </div>
          </section>

          <section className="ui-panel p-6">
            <h2 className="text-base font-semibold text-aegis-text">
              Steps to protect yourself
            </h2>
            <div className="mt-3 divide-y divide-aegis-border">
              {AFTER_STEPS.map((step) => (
                <div key={step.title} className="py-3 first:pt-0 last:pb-0">
                  <p className="text-sm font-medium text-aegis-text">
                    {step.title}
                  </p>
                  <p className="mt-0.5 text-xs leading-relaxed text-aegis-secondary">
                    {step.detail}
                  </p>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
