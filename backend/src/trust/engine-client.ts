import { HttpError } from "../middleware/errors.js";
import { engineResponseSchema } from "./response-schema.js";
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
    if (
      response.status === 400 ||
      response.status === 413 ||
      response.status === 422
    ) {
      throw new HttpError(
        400,
        "INVALID_INPUT",
        "Input could not be analyzed. Images must be valid PNG, JPEG, WebP, or GIF up to 5 MB and 16 megapixels.",
      );
    }
    if (response.ok) {
      const data = engineResponseSchema.parse(await response.json());
      return { engineStatus: "ok", result: data };
    }
  } catch (error) {
    if (error instanceof HttpError) throw error;
    // Fall through to honest gateway-only degraded briefing.
  } finally {
    clearTimeout(timer);
  }

  return {
    engineStatus: "degraded",
    result: buildDegradedBriefing(payload),
  };
}

function buildDegradedBriefing(
  payload: EnginePayload,
): Record<string, unknown> {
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
        : "Incomplete Scan (AI Analysis Unavailable)",
    summary: `AI analysis is unavailable or returned an invalid response; showing gateway-only URL/metadata signals (${score}/100, high uncertainty).`,
    plain_language_explanation:
      "Only URL syntax and file headers were inspected. Text and image authenticity remain unassessed. Do not interpret a low partial score as evidence of safety.",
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
        "AI analysis was unavailable — text patterns, claim heuristics, and ELA pixel forensics did not run.",
      ],
      limitations: [
        "This incomplete scan cannot establish safety. Scores are uncalibrated heuristics, not probabilities.",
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
      notes: ["AI analysis unavailable; pixel-level ELA was skipped."],
    },
    next_steps: [
      {
        id: "start-ai",
        priority: "verify",
        title: "Verify the request through an independent channel",
        detail:
          "Contact the organization using a known official app or saved number. Retry the scan later.",
      },
      {
        id: "preserve-vault",
        priority: "protect",
        title: "Protect credentials and pause payments",
        detail:
          "Do not share OTPs, passwords, or recovery phrases, and do not authorize unexpected payments.",
      },
    ],
    llm: {
      used: false,
      provider: null,
      model: null,
      note: "Gateway-only degraded fallback (AI analysis unavailable).",
    },
    recommended_vault_label: `Trust Scan (${score}/100)`,
    analyzed_inputs: {
      text: false,
      url: payload.url_signals.length > 0,
      media: Boolean(payload.media_signal),
    },
  };
}
