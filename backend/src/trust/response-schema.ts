import { z } from "zod";

const text = z.string().max(30_000);
const strings = z.array(text).max(500);
const score = z.number().int().min(0).max(100);
const nullableText = text.nullable();
const severity = z.enum(["info", "low", "medium", "high", "critical"]);
const archetype = z.enum([
  "phishing_impersonation",
  "investment_crypto",
  "fake_ecommerce",
  "job_task_scam",
  "ato_bec",
]);
const urlSignal = z.object({
  original: text,
  defanged: text,
  scheme: text,
  host: text,
  tld: text,
  subdomain_count: z.number().int().nonnegative(),
  is_ip_literal: z.boolean(),
  has_punycode: z.boolean(),
  has_userinfo: z.boolean(),
  is_shortener: z.boolean(),
  has_suspicious_tld: z.boolean(),
  has_risky_port: z.boolean(),
  is_http_only: z.boolean(),
  lookalike_brand: nullableText,
  suspicious_path_terms: strings,
  domain_age_days: z.number().nonnegative().nullable(),
  domain_created_at: nullableText,
  rdap_status: text,
  flags: strings,
});
const mediaSignal = z.object({
  file_name: nullableText,
  declared_mime: nullableText,
  detected_mime: nullableText,
  byte_size: z.number().nonnegative(),
  sha256: nullableText,
  sha3_256: nullableText,
  mime_mismatch: z.boolean(),
  width: z.number().nullable(),
  height: z.number().nullable(),
  camera_make: nullableText,
  camera_model: nullableText,
  software: nullableText,
  datetime_original: nullableText,
  datetime_modified: nullableText,
  has_exif: z.boolean(),
  ai_markers: strings,
  editor_markers: strings,
  metadata_flags: strings,
});

// Validate all fields rendered by the web client before forwarding an engine response.
export const engineResponseSchema = z.object({
  analysis_id: text,
  risk_score: score,
  risk_band: z.enum(["low", "guarded", "elevated", "critical"]),
  primary_threat: text,
  primary_archetype: archetype.nullable().optional(),
  scam_archetypes: z
    .array(
      z.object({
        key: archetype,
        label: text,
        score,
        matched_signals: strings,
      }),
    )
    .max(5)
    .default([]),
  upi_signals: z
    .array(
      z.object({
        raw: text,
        payee_address: nullableText,
        payee_name: nullableText,
        amount: nullableText,
        note: nullableText,
        flags: strings,
      }),
    )
    .max(5)
    .default([]),
  summary: text,
  plain_language_explanation: text,
  signal_breakdown: z.object({
    text_scam_score: score,
    url_risk_score: score,
    media_manipulation_score: score,
    misinformation_risk_score: score,
  }),
  uncertainty: z
    .object({
      level: z.enum(["low", "moderate", "high"]),
      confidence_low: score,
      confidence_high: score,
      margin: score,
      what_we_know: strings,
      what_is_uncertain: strings,
      limitations: strings,
    })
    .refine((v) => v.confidence_low <= v.confidence_high),
  evidence: z
    .array(
      z.object({
        id: text,
        category: text,
        status: z.enum(["observed", "unverified", "benign"]),
        severity,
        title: text,
        detail: text,
        source: text,
        excerpt: nullableText.optional(),
        weight: z.number(),
      }),
    )
    .max(500),
  highlights: z
    .array(
      z.object({
        start: z.number().int().nonnegative(),
        end: z.number().int().nonnegative(),
        excerpt: text,
        category: text,
        severity,
        label: text,
        explanation: text,
      }),
    )
    .max(500),
  url_signals: z.array(urlSignal).max(5),
  media_signal: mediaSignal.nullable(),
  media_forensics: z.object({
    analyzed: z.boolean(),
    format: nullableText,
    dimensions: nullableText,
    ela_performed: z.boolean(),
    ela_mean: z.number().nullable(),
    ela_std: z.number().nullable(),
    ela_max: z.number().nullable(),
    high_energy_ratio: z.number().nullable(),
    ela_assessment: nullableText,
    ela_preview_data_url: z
      .string()
      .max(2_000_000)
      .regex(/^data:image\/png;base64,[A-Za-z0-9+/=]+$/)
      .nullable(),
    notes: strings,
  }),
  next_steps: z
    .array(
      z.object({
        id: text,
        priority: z.enum(["immediate", "verify", "protect", "report"]),
        title: text,
        detail: text,
      }),
    )
    .max(30),
  llm: z.object({
    used: z.boolean(),
    provider: nullableText,
    model: nullableText,
    note: text,
  }),
  recommended_vault_label: text,
  analyzed_inputs: z.object({
    text: z.boolean(),
    url: z.boolean(),
    media: z.boolean(),
  }),
});
