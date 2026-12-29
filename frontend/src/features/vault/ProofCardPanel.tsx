import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { useEffect, useState, type ChangeEvent } from "react";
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

function buildPayload(source?: TrustAnalysisResult | null): ProofPayload {
  if (source) {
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
  return {
    schema: "aegis-proof-v1",
    analysis_id: crypto.randomUUID(),
    primary_threat: "Phishing & Impersonation",
    risk_score: 94,
    confidence_range: [82, 100],
    summary:
      "High-risk KYC phishing SMS + lookalike domain flagged by AEGIS TRUST.",
    scanned_at: new Date().toISOString(),
    indicators: ["hxxps://hdfc-kyc-verify[.]support/login"],
  };
}

function verifyProofJson(rawJson: string): {
  valid: boolean;
  reason: string;
  bundle?: SignedProofBundle;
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
        reason: "SHA3-256 digest mismatch — report content was modified after signing.",
        bundle: parsed,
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
            "Authentic — SHA3-256 digest and ML-DSA-65 post-quantum signature verified offline.",
          bundle: parsed,
        }
      : {
          valid: false,
          reason: "INVALID ML-DSA-65 signature — proof cannot be trusted.",
          bundle: parsed,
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
        reason: "Could not tamper JSON — check format first.",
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
    <section className="rounded-xl border border-aegis-gold/35 bg-aegis-panel p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl">
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
            Tamper-Proof .aegis Proof Card (ML-DSA-65 Offline Sign &amp; Verify)
          </p>
          <p className="mt-1.5 text-xs leading-relaxed text-aegis-muted">
            Export any Trust Briefing as a post-quantum signed proof bundle. Anyone can
            verify it offline — click <strong>Simulate Tampering</strong> to flip the risk
            score and watch verification fail immediately.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => generateSignedProof(proofSource)}
            className="gold-button rounded-lg px-4 py-2 text-xs font-bold uppercase tracking-wider"
          >
            {proofSource ? "Re-Sign Current Report" : "Sign Demo Proof Card"}
          </button>
          {bundleJson && (
            <button
              type="button"
              onClick={downloadProof}
              className="rounded-lg border border-aegis-gold/40 px-3 py-2 text-xs text-aegis-gold-soft hover:bg-aegis-gold/10"
            >
              Download .aegis.json
            </button>
          )}
        </div>
      </div>

      <div className="mt-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
            Verify Proof Envelope (Editable for Tamper Test)
          </span>
          <div className="flex flex-wrap gap-2">
            <label className="cursor-pointer rounded border border-aegis-border px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:border-aegis-gold/50">
              Upload .aegis.json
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
              className="rounded border border-red-500/45 bg-red-500/10 px-2.5 py-1 font-mono text-[10px] font-semibold text-red-300 hover:bg-red-500/20 disabled:opacity-40"
            >
              Simulate Tampering
            </button>
            <button
              type="button"
              disabled={!verifyInput.trim()}
              onClick={() => setVerification(verifyProofJson(verifyInput))}
              className="rounded border border-emerald-500/45 bg-emerald-500/10 px-2.5 py-1 font-mono text-[10px] font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40"
            >
              Verify Offline
            </button>
          </div>
        </div>

        <textarea
          rows={7}
          value={verifyInput}
          onChange={(e) => {
            setVerifyInput(e.target.value);
            setVerification(null);
          }}
          placeholder='Click "Sign Demo Proof Card" or paste a .aegis.json signed proof bundle...'
          className="w-full rounded-lg border border-aegis-border bg-black/75 p-3 font-mono text-[11px] text-zinc-200 focus:border-aegis-gold focus:outline-none"
        />

        {verification && (
          <div
            role="status"
            className={`rounded-lg border px-4 py-3 font-mono text-xs ${
              verification.valid
                ? "border-emerald-500/45 bg-emerald-500/10 text-emerald-200"
                : "border-red-500/50 bg-red-500/15 text-red-200"
            }`}
          >
            <strong>
              {verification.valid ? "✓ PROOF VERIFIED:" : "✕ TAMPER DETECTED:"}
            </strong>{" "}
            {verification.reason}
          </div>
        )}
      </div>
    </section>
  );
}
