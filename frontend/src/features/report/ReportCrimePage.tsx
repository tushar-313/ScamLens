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
  "Money lost to a scam",
  "Suspicious link, QR code, or message",
  "Fake job or paid-task offer",
  "Fake online store or order",
  "Investment or crypto fraud",
  "Someone hacked my account",
  "Someone impersonated a bank or official",
  "Other online fraud",
];

const EVIDENCE_CHECKLIST = [
  "Screenshots of the chat, SMS, or email",
  "Payment receipt or bank transaction ID (UTR)",
  "Suspicious website link, phone number, or UPI ID",
  "Date and approximate time it happened",
  "Copy of any call log or voice message",
];

const AFTER_STEPS = [
  {
    title: "Tell your bank right away",
    detail:
      "Use the official number on the back of your card or inside your banking app to freeze cards, UPI, or net banking.",
  },
  {
    title: "Secure your accounts",
    detail:
      "Change passwords for email, banking, and social apps from a clean device and turn on two-step sign-in.",
  },
  {
    title: "Watch out for fake “recovery agents”",
    detail:
      "Anyone contacting you later claiming they can recover your lost money for a fee is running another scam.",
  },
];

export default function ReportCrimePage({ onSaveToVault }: Props) {
  const [incidentType, setIncidentType] = useState(INCIDENT_TYPES[0]!);
  const [when, setWhen] = useState("");
  const [amount, setAmount] = useState("");
  const [sender, setSender] = useState("");
  const [referenceId, setReferenceId] = useState("");
  const [details, setDetails] = useState("");
  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [copied, setCopied] = useState(false);

  function buildSummary(): string {
    const lines = [
      "ONLINE FRAUD / SCAM REPORT SUMMARY",
      `Prepared: ${new Date().toLocaleString()}`,
      "",
      `Type: ${incidentType}`,
      `When it happened: ${when.trim() || "Not specified"}`,
      `Amount lost: ${amount.trim() || "None / not specified"}`,
      `Sender / Link / UPI ID: ${sender.trim() || "Not specified"}`,
      `Transaction / Reference ID: ${referenceId.trim() || "Not specified"}`,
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
    link.download = "fraud-report-summary.txt";
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-8">
      <header className="max-w-2xl space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-aegis-text md:text-3xl">
          Report a scam or cybercrime
        </h1>
        <p className="text-sm leading-relaxed text-aegis-secondary">
          Get help fast, organize your details privately in your browser, and
          take your summary straight to official authorities. Nothing on this
          page is sent automatically.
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
                Lost money? Contact help right away.
              </h2>
              <p className="max-w-xl text-sm leading-relaxed text-red-800 dark:text-red-100/85">
                Reporting quickly gives banks the best chance to freeze the
                money. In India, call the National Cyber Crime Helpline at{" "}
                <strong className="tabular">1930</strong> or file online.
                Outside India, call your bank and your local fraud helpline.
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
              Stays strictly on your device — copy or download it when filing
              your complaint.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label htmlFor="report-type" className="ui-label">
                What happened?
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
              <label htmlFor="report-amount" className="ui-label">
                Amount lost{" "}
                <span className="font-normal text-aegis-muted">(optional)</span>
              </label>
              <input
                id="report-amount"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                placeholder="e.g. ₹5,000 or None"
                className="ui-input px-3 py-2"
              />
            </div>

            <div>
              <label htmlFor="report-sender" className="ui-label">
                Phone, email, link, or UPI ID
              </label>
              <input
                id="report-sender"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="Who contacted you?"
                className="ui-input px-3 py-2"
              />
            </div>

            <div>
              <label htmlFor="report-ref" className="ui-label">
                Transaction / UTR ID{" "}
                <span className="font-normal text-aegis-muted">(optional)</span>
              </label>
              <input
                id="report-ref"
                value={referenceId}
                onChange={(e) => setReferenceId(e.target.value)}
                placeholder="From your bank or UPI app"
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
                placeholder="Example: Got a message saying my KYC expired, clicked a link, and entered an OTP…"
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
                  title: `Fraud report: ${incidentType}`.slice(0, 80),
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
              Keep these ready before filing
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
              Protect yourself right now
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
