import { randomUUID } from "node:crypto";
import type { MediaSignal } from "./media-signals.js";
import type { UrlSignal } from "./url-signals.js";

export interface DemoSample {
  id: string;
  title: string;
  kind: string;
  description: string;
  text: string;
  url: string;
}

export const FALLBACK_SAMPLES: DemoSample[] = [
  {
    id: "phishing-sms",
    title: "Phishing SMS",
    kind: "Phishing & Impersonation",
    description: "Urgent OTP request with lookalike URL.",
    text: "FINAL NOTICE: Your bank KYC expired today. Share your OTP immediately at https://kyc-verify-portal.support/login",
    url: "https://kyc-verify-portal.support/login",
  },
  {
    id: "upi-quishing",
    title: "UPI QR Request",
    kind: "Quishing + UPI",
    description: "Payment intent disguised as a refund.",
    text: "Scan this QR code to claim your instant refund.",
    url: "upi://pay?pa=refund-desk@ybl&pn=Refund%20Desk&am=5000&tn=Claim%20Refund",
  },
];

export interface EnginePayload {
  text: string;
  url?: string;
  context?: string;
  source_channel?: "web" | "sms" | "qr" | "extension" | "email";
  url_signals: UrlSignal[];
  media_signal?: MediaSignal;
  media?: {
    base64_data: string;
    mime_type?: string;
    file_name?: string;
  };
}

export async function fetchEngineHealth(
  engineUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  reachable: boolean;
  forensicsEnabled: boolean;
  llmEnabled: boolean;
  llmProvider: string | null;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  try {
    const response = await fetchImpl(`${engineUrl.replace(/\/$/, "")}/health`, {
      signal: controller.signal,
    });
    if (!response.ok) {
      return {
        reachable: false,
        forensicsEnabled: false,
        llmEnabled: false,
        llmProvider: null,
      };
    }
    const body = (await response.json()) as Record<string, unknown>;
    return {
      reachable: true,
      forensicsEnabled: Boolean(body.forensicsEnabled),
      llmEnabled: Boolean(body.llmEnabled),
      llmProvider:
        typeof body.llmProvider === "string" ? body.llmProvider : null,
    };
  } catch {
    return {
      reachable: false,
      forensicsEnabled: false,
      llmEnabled: false,
      llmProvider: null,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function callAnalyzeEngine(
  engineUrl: string,
  payload: EnginePayload,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  engineStatus: "ok" | "degraded";
  result: Record<string, unknown>;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const response = await fetchImpl(
      `${engineUrl.replace(/\/$/, "")}/analyze`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      },
    );
    if (response.ok) {
      const data = (await response.json()) as Record<string, unknown>;
      return { engineStatus: "ok", result: data };
    }
  } catch {
    // Fall through to honest gateway-only degraded briefing.
  } finally {
    clearTimeout(timer);
  }

  return {
    engineStatus: "degraded",
    result: buildDegradedBriefing(payload),
  };
}

function buildDegradedBriefing(payload: EnginePayload): Record<string, unknown> {
  const urlFlags = payload.url_signals.flatMap((u) => u.flags);
  const mediaFlags = payload.media_signal?.metadata_flags ?? [];
  const score = Math.min(
    100,
    urlFlags.length * 16 +
      mediaFlags.filter((f) => f !== "missing_exif").length * 18,
  );
  const band =
    score >= 70
      ? "critical"
      : score >= 45
        ? "elevated"
        : score >= 20
          ? "guarded"
          : "low";
  const evidence = [
    ...payload.url_signals
      .filter((u) => u.flags.length > 0)
      .map((u, idx) => ({
        id: `gw-url-${idx}`,
        category: "url",
        status: "observed",
        severity:
          u.lookalike_brand || u.has_punycode || u.has_userinfo
            ? "high"
            : "medium",
        title: `Gateway URL flags on ${u.host || "link"}`,
        detail: `Signals observed: ${u.flags.join(", ").replaceAll("_", " ")}.`,
        source: "Trust Gateway (Degraded Mode)",
        excerpt: u.defanged,
        weight: u.flags.length * 16,
      })),
    ...(payload.media_signal?.ai_markers.length
      ? [
          {
            id: "gw-media-ai",
            category: "media",
            status: "observed",
            severity: "high",
            title: "AI metadata markers detected",
            detail: `Matched: ${payload.media_signal.ai_markers.join(", ")}.`,
            source: "Trust Gateway (Degraded Mode)",
            excerpt: payload.media_signal.software,
            weight: 32,
          },
        ]
      : []),
  ];

  return {
    analysis_id: randomUUID(),
    risk_score: score,
    risk_band: band,
    primary_threat:
      evidence.length > 0
        ? "Gateway-Detected Suspicious Signals"
        : "Incomplete Scan (AI Engine Offline)",
    summary: `FastAPI AI engine is currently offline; showing gateway-only URL/metadata signals (${score}/100, high uncertainty).`,
    plain_language_explanation:
      "Only the Node Trust Gateway ran URL and file-header inspection. Start the FastAPI AI engine on port 8000 for text scam highlighting, claim uncertainty scoring, and pixel-level Error Level Analysis.",
    signal_breakdown: {
      text_scam_score: 0,
      url_risk_score: Math.min(100, urlFlags.length * 16),
      media_manipulation_score: Math.min(
        100,
        mediaFlags.filter((f) => f !== "missing_exif").length * 18,
      ),
      misinformation_risk_score: 0,
    },
    uncertainty: {
      level: "high",
      confidence_low: Math.max(0, score - 26),
      confidence_high: Math.min(100, score + 26),
      margin: 26,
      what_we_know: [
        "Gateway URL syntax and file-header metadata checks completed.",
      ],
      what_is_uncertain: [
        "FastAPI AI engine was unreachable — text patterns, claim heuristics, and ELA pixel forensics did not run.",
      ],
      limitations: [
        "Start ai-engine on port 8000 for full multi-signal scoring.",
      ],
    },
    evidence,
    highlights: [],
    url_signals: payload.url_signals,
    media_signal: payload.media_signal ?? null,
    media_forensics: {
      analyzed: false,
      format: null,
      dimensions: null,
      ela_performed: false,
      ela_mean: null,
      ela_std: null,
      ela_max: null,
      high_energy_ratio: null,
      ela_assessment: null,
      ela_preview_data_url: null,
      notes: ["AI engine offline; pixel-level ELA was skipped."],
    },
    next_steps: [
      {
        id: "start-ai",
        priority: "verify",
        title: "Verify manually or start the FastAPI AI engine",
        detail:
          "Until the AI engine is online, text scams and image edits are not fully analyzed.",
      },
      {
        id: "preserve-vault",
        priority: "protect",
        title: "Seal sensitive records in your PQC Vault",
        detail:
          "Use the AEGIS VAULT tab to encrypt and ML-DSA-65 sign evidence client-side.",
      },
    ],
    llm: {
      used: false,
      provider: null,
      model: null,
      note: "Gateway-only degraded fallback (AI engine offline).",
    },
    recommended_vault_label: `Trust Scan (${score}/100)`,
    analyzed_inputs: {
      text: Boolean(payload.text.trim()),
      url: payload.url_signals.length > 0,
      media: Boolean(payload.media_signal),
    },
  };
}
