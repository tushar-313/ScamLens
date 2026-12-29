import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { useEffect, useState, type ChangeEvent } from "react";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  FileCheckIcon,
  UploadIcon,
  XCircleIcon,
} from "../../components/Icons";
import type { TrustAnalysisResult } from "../../services/trust";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
} from "../../services/vault";

export interface ProofPayload {
  schema: "aegis-proof-v1";
  analysis_id: string;
  primary_threat: string;
  risk_score: number;
  confidence_range: [number, number];
  summary: string;
  scanned_at: string;
  indicators: string[];
}

export interface SignedProofBundle {
  payload: ProofPayload;
  sha3_256: string;
  dsa_public_key: string;
  ml_dsa65_signature: string;
  signed_at: string;
}

const DOMAIN_TAG = new TextEncoder().encode("AEGIS-TRUST-PROOF-V1\0");

function canonicalBytes(payload: ProofPayload): Uint8Array {
  const ordered = {
    schema: payload.schema,
    analysis_id: payload.analysis_id,
    primary_threat: payload.primary_threat,
    risk_score: payload.risk_score,
    confidence_range: payload.confidence_range,
    summary: payload.summary,
    scanned_at: payload.scanned_at,
    indicators: payload.indicators,
  };
  const body = new TextEncoder().encode(JSON.stringify(ordered));
  const combined = new Uint8Array(DOMAIN_TAG.length + body.length);
  combined.set(DOMAIN_TAG, 0);
  combined.set(body, DOMAIN_TAG.length);
  return combined;
}

function buildPayload(source: TrustAnalysisResult): ProofPayload {
  return {
    schema: "aegis-proof-v1",
    analysis_id: source.analysis_id,
    primary_threat: source.primary_threat,
    risk_score: source.risk_score,
    confidence_range: [
      source.uncertainty.confidence_low,
      source.uncertainty.confidence_high,
    ],
    summary: source.summary,
    scanned_at: source.gateway.scannedAt,
    indicators: [
      ...source.url_signals.map((u) => u.defanged),
      ...(source.upi_signals ?? []).map(
        (u) => `upi:${u.payee_address ?? "unknown"}`,
      ),
    ].slice(0, 5),
  };
}

function verifyProofJson(rawJson: string): {
  valid: boolean;
  reason: string;
} {
  try {
    const parsed = JSON.parse(rawJson) as SignedProofBundle;
    if (
      !parsed?.payload ||
      parsed.payload.schema !== "aegis-proof-v1" ||
      !parsed.dsa_public_key ||
      !parsed.ml_dsa65_signature ||
      !parsed.sha3_256
    ) {
      return { valid: false, reason: "Missing required proof fields." };
    }
    const message = canonicalBytes(parsed.payload);
    const computedHash = bytesToHex(sha3_256(message));
    if (computedHash !== parsed.sha3_256) {
      return {
        valid: false,
        reason:
          "SHA3-256 digest mismatch — report content was modified after signing.",
      };
    }
    const ok = ml_dsa65.verify(
      base64UrlToBytes(parsed.ml_dsa65_signature),
      message,
      base64UrlToBytes(parsed.dsa_public_key),
    );
    return ok
      ? {
          valid: true,
          reason:
            "SHA3-256 digest and ML-DSA-65 signature verified offline.",
        }
      : {
          valid: false,
          reason: "Invalid ML-DSA-65 signature — proof cannot be trusted.",
        };
  } catch {
    return { valid: false, reason: "Invalid JSON or malformed proof envelope." };
  }
}

interface Props {
  proofSource?: TrustAnalysisResult | null;
}

export default function ProofCardPanel({ proofSource }: Props) {
  const [bundleJson, setBundleJson] = useState("");
  const [verifyInput, setVerifyInput] = useState("");
  const [verification, setVerification] = useState<{
    valid: boolean;
    reason: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);

  function generateSignedProof(source?: TrustAnalysisResult | null) {
    if (!source) return;
    setBusy(true);
    try {
      const payload = buildPayload(source);
      const message = canonicalBytes(payload);
      const digest = bytesToHex(sha3_256(message));
      const keys = ml_dsa65.keygen();
      const signature = ml_dsa65.sign(message, keys.secretKey);
      const bundle: SignedProofBundle = {
        payload,
        sha3_256: digest,
        dsa_public_key: bytesToBase64Url(keys.publicKey),
        ml_dsa65_signature: bytesToBase64Url(signature),
        signed_at: new Date().toISOString(),
      };
      const formatted = JSON.stringify(bundle, null, 2);
      setBundleJson(formatted);
      setVerifyInput(formatted);
      setVerification(verifyProofJson(formatted));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (proofSource) {
      generateSignedProof(proofSource);
    }
  }, [proofSource]);

  function simulateTamper() {
    if (!verifyInput.trim()) return;
    try {
      const parsed = JSON.parse(verifyInput) as SignedProofBundle;
      parsed.payload.risk_score = parsed.payload.risk_score > 50 ? 12 : 95;
      const tampered = JSON.stringify(parsed, null, 2);
      setVerifyInput(tampered);
      setVerification(verifyProofJson(tampered));
    } catch {
      setVerification({
        valid: false,
        reason: "Could not modify JSON — check format first.",
      });
    }
  }

  function downloadProof() {
    if (!bundleJson) return;
    const blob = new Blob([bundleJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "aegis-report-proof.aegis.json";
    link.click();
    URL.revokeObjectURL(url);
  }

  function uploadProof(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setVerifyInput(reader.result);
        setVerification(verifyProofJson(reader.result));
      }
    };
    reader.readAsText(file);
    event.target.value = "";
  }

  return (
    <section className="ui-panel p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl space-y-1">
          <h2 className="text-base font-semibold text-aegis-text">
            Signed proof card verifier
          </h2>
          <p className="text-xs leading-relaxed text-aegis-secondary">
            Export an inspection as a SHA3-256 hashed, ML-DSA-65 signed{" "}
            <code className="font-mono text-aegis-gold-soft">.aegis.json</code>{" "}
            bundle and verify it offline. Changing even one digit breaks the
            signature.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy || !proofSource}
            onClick={() => generateSignedProof(proofSource)}
            className="ui-btn-primary"
          >
            <FileCheckIcon width={14} height={14} />
            {proofSource ? "Re-sign report" : "Run a scan to sign"}
          </button>
          {bundleJson && (
            <button
              type="button"
              onClick={downloadProof}
              className="ui-btn-secondary"
            >
              Download JSON
            </button>
          )}
        </div>
      </div>

      <div className="mt-5 space-y-3 border-t border-aegis-border pt-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="proof-json" className="ui-label mb-0">
            Proof envelope
          </label>
          <div className="flex flex-wrap gap-2">
            <label className="ui-btn-secondary cursor-pointer py-1 text-xs">
              <UploadIcon width={13} height={13} />
              Upload
              <input
                type="file"
                accept=".json,application/json"
                onChange={uploadProof}
                className="sr-only"
              />
            </label>
            <button
              type="button"
              disabled={!verifyInput.trim()}
              onClick={simulateTamper}
              className="ui-btn-ghost py-1 text-xs text-red-700 dark:text-red-300 hover:bg-red-500/10 hover:text-red-800 dark:text-red-200 disabled:opacity-40"
            >
              <AlertTriangleIcon width={13} height={13} />
              Test tamper
            </button>
            <button
              type="button"
              disabled={!verifyInput.trim()}
              onClick={() => setVerification(verifyProofJson(verifyInput))}
              className="ui-btn-secondary py-1 text-xs"
            >
              Verify offline
            </button>
          </div>
        </div>

        <textarea
          id="proof-json"
          rows={7}
          value={verifyInput}
          onChange={(e) => {
            setVerifyInput(e.target.value);
            setVerification(null);
          }}
          placeholder="Run an inspection in Scanner and choose Sign proof, or paste a .aegis.json bundle to verify…"
          className="ui-input px-3.5 py-2.5 font-mono text-xs"
        />

        {verification && (
          <div
            role="status"
            className={`flex items-center gap-2.5 rounded-lg border px-4 py-3 text-xs ${
              verification.valid
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                : "border-red-500/40 bg-red-500/10 text-red-800 dark:text-red-200"
            }`}
          >
            {verification.valid ? (
              <CheckCircleIcon width={16} height={16} className="shrink-0" />
            ) : (
              <XCircleIcon width={16} height={16} className="shrink-0" />
            )}
            <span>
              <strong>
                {verification.valid ? "Verified:" : "Verification failed:"}
              </strong>{" "}
              {verification.reason}
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
