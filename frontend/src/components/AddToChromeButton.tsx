import { useState } from "react";
import {
  CheckCircleIcon,
  ChromeIcon,
  DownloadIcon,
  XCircleIcon,
} from "./Icons";

interface Props {
  variant?: "secondary" | "primary";
  className?: string;
}

export default function AddToChromeButton({
  variant = "secondary",
  className = "",
}: Props) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  async function copyUrl() {
    try {
      await navigator.clipboard.writeText("chrome://extensions");
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className={`${
          variant === "primary" ? "ui-btn-primary" : "ui-btn-secondary"
        } ${className}`}
      >
        <ChromeIcon width={15} height={15} />
        Add to Chrome
      </button>

      {open && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="chrome-ext-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
          onClick={() => setOpen(false)}
        >
          <div
            className="ui-panel w-full max-w-md space-y-5 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-aegis-border bg-aegis-panel-2 text-aegis-gold">
                  <ChromeIcon width={20} height={20} />
                </span>
                <div>
                  <h2
                    id="chrome-ext-title"
                    className="text-base font-semibold text-aegis-text"
                  >
                    Add Aegis Trust to Chrome
                  </h2>
                  <p className="text-xs text-aegis-muted">
                    Works in Chrome, Brave &amp; Edge (takes ~30 seconds)
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close"
                onClick={() => setOpen(false)}
                className="cursor-pointer rounded-md p-1 text-aegis-muted transition hover:bg-aegis-panel-2 hover:text-aegis-text"
              >
                <XCircleIcon width={18} height={18} />
              </button>
            </div>

            <a
              href="/aegis-trust-extension.zip"
              download="aegis-trust-extension.zip"
              className="ui-btn-primary w-full py-2.5 text-sm"
            >
              <DownloadIcon width={16} height={16} />
              Download extension (.zip)
            </a>

            <ol className="space-y-3 border-t border-aegis-border pt-4 text-sm text-aegis-secondary">
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-aegis-panel-2 text-xs font-semibold text-aegis-text">
                  1
                </span>
                <span>Unzip the downloaded file on your computer.</span>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-aegis-panel-2 text-xs font-semibold text-aegis-text">
                  2
                </span>
                <div className="space-y-1.5">
                  <span>
                    Open{" "}
                    <code className="rounded bg-aegis-panel-2 px-1.5 py-0.5 font-mono text-xs text-aegis-text">
                      chrome://extensions
                    </code>{" "}
                    and turn on <strong>Developer mode</strong> (top right).
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyUrl()}
                    className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-aegis-gold hover:underline"
                  >
                    {copied ? (
                      <>
                        <CheckCircleIcon width={13} height={13} />
                        Copied chrome://extensions
                      </>
                    ) : (
                      "Copy chrome://extensions"
                    )}
                  </button>
                </div>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-aegis-panel-2 text-xs font-semibold text-aegis-text">
                  3
                </span>
                <span>
                  Click <strong>Load unpacked</strong> and select the unzipped{" "}
                  <code className="rounded bg-aegis-panel-2 px-1 py-0.5 font-mono text-xs text-aegis-text">
                    extension
                  </code>{" "}
                  folder.
                </span>
              </li>
            </ol>

            <p className="rounded-lg border border-aegis-border bg-aegis-well px-3.5 py-2.5 text-xs leading-relaxed text-aegis-muted">
              Once installed, right-click any suspicious link or text on a
              webpage and pick <strong>Inspect with AEGIS TRUST</strong>.
            </p>
          </div>
        </div>
      )}
    </>
  );
}
