export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type EvidenceStatus = "observed" | "unverified" | "benign";
export type RiskBand = "low" | "guarded" | "elevated" | "critical";
export type UncertaintyLevel = "low" | "moderate" | "high";

export interface DemoSample {
  id: string;
  title: string;
  kind: string;
  description: string;
  text: string;
  url: string;
}

export interface UrlSignal {
  original: string;
  defanged: string;
  scheme: string;
  host: string;
  tld: string;
  subdomain_count: number;
  is_ip_literal: boolean;
  has_punycode: boolean;
  has_userinfo: boolean;
  is_shortener: boolean;
  has_suspicious_tld: boolean;
  has_risky_port: boolean;
  is_http_only: boolean;
  lookalike_brand: string | null;
  suspicious_path_terms: string[];
  domain_age_days: number | null;
  domain_created_at: string | null;
  rdap_status: string;
  flags: string[];
}

export interface MediaSignal {
  file_name: string | null;
  declared_mime: string | null;
  detected_mime: string | null;
  byte_size: number;
  sha256: string | null;
  sha3_256: string | null;
  mime_mismatch: boolean;
  width: number | null;
  height: number | null;
  camera_make: string | null;
  camera_model: string | null;
  software: string | null;
  datetime_original: string | null;
  datetime_modified: string | null;
  has_exif: boolean;
  ai_markers: string[];
  editor_markers: string[];
  metadata_flags: string[];
}

export interface TextHighlight {
  start: number;
  end: number;
  excerpt: string;
  category: string;
  severity: Severity;
  label: string;
  explanation: string;
}

export interface EvidenceItem {
  id: string;
  category: string;
  status: EvidenceStatus;
  severity: Severity;
  title: string;
  detail: string;
  source: string;
  excerpt: string | null;
  weight: number;
}

export interface UncertaintyInfo {
  level: UncertaintyLevel;
  confidence_low: number;
  confidence_high: number;
  margin: number;
  what_we_know: string[];
  what_is_uncertain: string[];
  limitations: string[];
}

export interface MediaForensicsResult {
  analyzed: boolean;
  format: string | null;
  dimensions: string | null;
  ela_performed: boolean;
  ela_mean: number | null;
  ela_std: number | null;
  ela_max: number | null;
  high_energy_ratio: number | null;
  ela_assessment: string | null;
  ela_preview_data_url: string | null;
  notes: string[];
}

export interface NextStep {
  id: string;
  priority: "immediate" | "verify" | "protect" | "report";
  title: string;
  detail: string;
}

export interface TrustAnalysisResult {
  analysis_id: string;
  risk_score: number;
  risk_band: RiskBand;
  primary_threat: string;
  summary: string;
  plain_language_explanation: string;
  signal_breakdown: {
    text_scam_score: number;
    url_risk_score: number;
    media_manipulation_score: number;
    misinformation_risk_score: number;
  };
  uncertainty: UncertaintyInfo;
  evidence: EvidenceItem[];
  highlights: TextHighlight[];
  url_signals: UrlSignal[];
  media_signal: MediaSignal | null;
  media_forensics: MediaForensicsResult;
  next_steps: NextStep[];
  llm: {
    used: boolean;
    provider: string | null;
    model: string | null;
    note: string;
  };
  recommended_vault_label: string;
  analyzed_inputs: {
    text: boolean;
    url: boolean;
    media: boolean;
  };
  gateway: {
    engineStatus: "ok" | "degraded";
    databaseConnected: boolean;
    rdapEnabled: boolean;
    scannedAt: string;
  };
}

export interface TrustStatus {
  status: string;
  databaseConnected: boolean;
  rdapEnabled: boolean;
  aiEngine: {
    reachable: boolean;
    forensicsEnabled: boolean;
    llmEnabled: boolean;
    llmProvider: string | null;
  };
}

const baseUrl =
  import.meta.env.VITE_API_BASE_URL ??
  (import.meta.env.DEV ? "http://127.0.0.1:3001" : undefined);

function apiUrl(path: string): string {
  if (!baseUrl) throw new Error("API URL is not configured");
  return `${baseUrl.replace(/\/$/, "")}${path}`;
}

export class TrustApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export const trustApi = {
  async status(): Promise<TrustStatus> {
    const res = await fetch(apiUrl("/trust/status"));
    if (!res.ok) throw new TrustApiError(res.status, "STATUS_FAILED", "Status unavailable");
    return (await res.json()) as TrustStatus;
  },

  async samples(): Promise<DemoSample[]> {
    const res = await fetch(apiUrl("/trust/samples"));
    if (!res.ok) throw new TrustApiError(res.status, "SAMPLES_FAILED", "Samples unavailable");
    const body = (await res.json()) as { samples: DemoSample[] };
    return body.samples;
  },

  async analyze(input: {
    text: string;
    url?: string;
    media?: {
      base64_data: string;
      mime_type?: string;
      file_name?: string;
    };
  }): Promise<TrustAnalysisResult> {
    const res = await fetch(apiUrl("/trust/analyze"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    });
    if (!res.ok) {
      const payload = (await res.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new TrustApiError(
        res.status,
        payload?.error?.code ?? "REQUEST_FAILED",
        payload?.error?.message ?? "Scan could not be completed.",
      );
    }
    return (await res.json()) as TrustAnalysisResult;
  },
};

export function formatVaultReport(result: TrustAnalysisResult): {
  title: string;
  body: string;
} {
  const lines = [
    `AEGIS TRUST EVIDENCE REPORT`,
    `Analysis ID: ${result.analysis_id}`,
    `Scanned At: ${result.gateway.scannedAt}`,
    `Primary Assessment: ${result.primary_threat}`,
    `Risk Score: ${result.risk_score}/100 (calibrated range ${result.uncertainty.confidence_low}-${result.uncertainty.confidence_high}, ${result.uncertainty.level} uncertainty)`,
    "",
    `Summary: ${result.summary}`,
    "",
    "Observed & Unverified Signals:",
    ...result.evidence.slice(0, 10).map(
      (item, idx) =>
        `${idx + 1}. [${item.status.toUpperCase()} / ${item.severity.toUpperCase()}] ${item.title} — ${item.detail}`,
    ),
  ];
  if (result.url_signals.length > 0) {
    lines.push(
      "",
      "URLs (Defanged):",
      ...result.url_signals.map(
        (u) => `- ${u.defanged} (flags: ${u.flags.join(", ") || "none"})`,
      ),
    );
  }
  if (result.media_signal?.sha3_256) {
    lines.push(
      "",
      `Media SHA3-256: ${result.media_signal.sha3_256}`,
      `Media File: ${result.media_signal.file_name ?? "uploaded image"} (${result.media_signal.detected_mime ?? "unknown"})`,
    );
  }
  lines.push(
    "",
    "Next Steps:",
    ...result.next_steps.map((s) => `- [${s.priority.toUpperCase()}] ${s.title}`),
  );
  // Vault record plaintext cap is 16 KiB; trim cleanly if needed.
  return {
    title: result.recommended_vault_label.slice(0, 80),
    body: lines.join("\n").slice(0, 12_000),
  };
}
