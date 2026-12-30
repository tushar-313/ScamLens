import { useState } from "react";
import {
  ArrowRightIcon,
  CheckCircleIcon,
  DownloadIcon,
} from "../../components/Icons";

interface Props {
  onSaveToVault: (draft: { title: string; body: string }) => void;
}

const INCIDENT_TYPES = [
  "Account hacked or locked out",
  "Impersonation or fake profile",
  "Harassment or cyberstalking",
  "Blackmail, extortion, or threats",
  "Altered photo or deepfake",
  "Identity theft or data leak",
  "Suspicious link, QR, or message",
  "Online scam or fraud",
  "Other",
];

const EVIDENCE_ITEMS = [
  "Screenshots of messages or posts",
  "Profile link, number, or email",
  "Date and time",
  "Original photo or file",
  "Payment receipt (if any)",
];

const REMINDERS = [
  "Save screenshots before blocking.",
  "Change passwords & turn on 2-step sign-in.",
  "Tell someone you trust or alert your bank.",
];

export default function ReportCrimePage({ onSaveToVault }: Props) {
  const [incidentType, setIncidentType] = useState(INCIDENT_TYPES[0]!);
  const [sender, setSender] = useState("");
  const [when, setWhen] = useState("");
  const [details, setDetails] = useState("");
  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [copied, setCopied] = useState(false);

  function buildSummary(): string {
    return [
      "ONLINE SAFETY / CYBERCRIME REPORT",
      `Date prepared: ${new Date().toLocaleString()}`,
      `Type: ${incidentType}`,
      `Involved: ${sender.trim() || "—"}`,
      `When: ${when.trim() || "—"}`,
      "",
      details.trim() || "(Add details here)",
      "",
      "Checklist:",
      ...EVIDENCE_ITEMS.map(
        (item, idx) => `${checked[idx] ? "[x]" : "[ ]"} ${item}`,
      ),
    ].join("\n");
  }

  async function copySummary() {
    try {
      await navigator.clipboard.writeText(buildSummary());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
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
    link.download = "cybercrime-report.txt";
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <header className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
          Report a cybercrime
        </h1>
        <p className="text-sm text-aegis-secondary">
          Organize your details privately, then file through official channels.
        </p>
      </header>

      {/* Single calm help bar */}
      <div className="ui-panel flex flex-wrap items-center justify-between gap-4 px-5 py-4">
        <p className="text-sm font-medium text-aegis-text">
          Need urgent help?{" "}
          <span className="font-normal text-aegis-secondary">
            Official India helpline &amp; portal.
          </span>
        </p>
        <div className="flex flex-wrap gap-2">
          <a href="tel:1930" className="ui-btn-primary py-2">
            Call 1930
          </a>
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noreferrer"
            className="ui-btn-secondary py-2"
          >
            cybercrime.gov.in
            <ArrowRightIcon width={14} height={14} />
          </a>
        </div>
      </div>

      {/* Focused report form */}
      <section className="ui-panel space-y-4 p-6">
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="report-type" className="ui-label">
              Incident type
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
              When did it happen?
            </label>
            <input
              id="report-when"
              value={when}
              onChange={(e) => setWhen(e.target.value)}
              placeholder="e.g. Today, 2:15 PM"
              className="ui-input px-3 py-2"
            />
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="report-sender" className="ui-label">
              Account, phone number, email, or link
            </label>
            <input
              id="report-sender"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="Profile link, handle, number, or URL"
              className="ui-input px-3 py-2"
            />
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="report-details" className="ui-label">
              What happened?
            </label>
            <textarea
              id="report-details"
              rows={3}
              value={details}
              onChange={(e) => setDetails(e.target.value)}
              placeholder="Short summary in your own words…"
              className="ui-input px-3 py-2"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 border-t border-aegis-border pt-4">
          <button
            type="button"
            onClick={() => void copySummary()}
            className="ui-btn-primary"
          >
            {copied ? (
              <>
                <CheckCircleIcon width={15} height={15} />
                Copied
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
            Download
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
            Save to Vault
            <ArrowRightIcon width={14} height={14} />
          </button>
        </div>
      </section>

      {/* Light 2-column checklist strip */}
      <div className="ui-panel grid divide-y divide-aegis-border sm:grid-cols-2 sm:divide-x sm:divide-y-0">
        <div className="p-5">
          <h2 className="text-sm font-semibold text-aegis-text">
            Keep ready
          </h2>
          <div className="mt-3 space-y-2">
            {EVIDENCE_ITEMS.map((item, idx) => (
              <label
                key={item}
                className="flex cursor-pointer items-center gap-2.5 text-sm"
              >
                <input
                  type="checkbox"
                  checked={Boolean(checked[idx])}
                  onChange={() =>
                    setChecked((prev) => ({ ...prev, [idx]: !prev[idx] }))
                  }
                  className="h-4 w-4 shrink-0 rounded accent-[#e8c15a]"
                />
                <span
                  className={
                    checked[idx]
                      ? "text-aegis-muted line-through"
                      : "text-aegis-secondary"
                  }
                >
                  {item}
                </span>
              </label>
            ))}
          </div>
        </div>

        <div className="p-5">
          <h2 className="text-sm font-semibold text-aegis-text">
            Quick reminders
          </h2>
          <ul className="mt-3 space-y-2 text-sm text-aegis-secondary">
            {REMINDERS.map((tip) => (
              <li key={tip}>{tip}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
