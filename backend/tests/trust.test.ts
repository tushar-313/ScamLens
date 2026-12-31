import assert from "node:assert/strict";
import { test } from "node:test";
import request from "supertest";
import { createApp } from "../src/app.js";
import { readConfig } from "../src/config/env.js";
import { extractMediaSignal } from "../src/trust/media-signals.js";
import { analyzeUrlSignals, collectUrls } from "../src/trust/url-signals.js";

const ORIGIN = "http://127.0.0.1:5173";

test("collectUrls extracts and deduplicates inline + explicit URLs", () => {
  const urls = collectUrls(
    "Visit https://hdfc-kyc-verify.support/login now. Also https://hdfc-kyc-verify.support/login!",
    "https://hdfc-kyc-verify.support/login",
  );
  assert.deepEqual(urls, ["https://hdfc-kyc-verify.support/login"]);
});

test("analyzeUrlSignals flags lookalike, suspicious TLD, HTTP, and credential path", async () => {
  const [signal] = await analyzeUrlSignals(
    ["http://binance-airdrop-claim.xyz/wallet/verify"],
    { enableRdap: false },
  );
  assert.ok(signal);
  assert.equal(signal.lookalike_brand, "binance");
  assert.equal(signal.has_suspicious_tld, true);
  assert.equal(signal.is_http_only, true);
  assert.ok(signal.suspicious_path_terms.includes("wallet"));
  assert.ok(signal.suspicious_path_terms.includes("verify"));
  assert.equal(signal.rdap_status, "skipped");
});

test("analyzeUrlSignals flags refund/reward keywords on untrusted host but skips trusted domains", async () => {
  const [risky, trusted] = await analyzeUrlSignals(
    ["http://upi-refund-process.example", "https://www.amazon.in/rewards"],
    { enableRdap: false },
  );
  assert.ok(risky);
  assert.ok(risky.flags.includes("host_lure_keywords"));
  assert.ok(risky.flags.includes("host_lure_upi"));
  assert.ok(risky.flags.includes("host_lure_refund"));
  assert.ok(trusted);
  assert.equal(trusted.flags.includes("host_lure_keywords"), false);
  assert.equal(trusted.suspicious_path_terms.length, 0);
});

test("extractMediaSignal detects MIME mismatch and AI marker metadata", () => {
  const fakePng = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.from("0000IHDR"),
    Buffer.from([0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40]),
    Buffer.from("Software: Midjourney v6 Adobe Photoshop"),
  ]);
  const extracted = extractMediaSignal({
    base64_data: fakePng.toString("base64"),
    mime_type: "image/jpeg",
    file_name: "fake.jpg",
  });
  assert.ok(extracted);
  assert.equal(extracted.signal.detected_mime, "image/png");
  assert.equal(extracted.signal.mime_mismatch, true);
  assert.ok(extracted.signal.ai_markers.includes("midjourney"));
  assert.ok(extracted.signal.editor_markers.includes("photoshop"));
  assert.ok(extracted.signal.sha3_256);
});

test("trust routes work statelessly without PostgreSQL", async () => {
  const config = readConfig({
    NODE_ENV: "test",
    FRONTEND_ORIGIN: ORIGIN,
    AI_ENGINE_URL: "http://127.0.0.1:8000",
    ENABLE_RDAP_LOOKUP: "false",
  });
  const stubFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          forensicsEnabled: true,
          llmEnabled: false,
          llmProvider: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        analysis_id: "test-id",
        risk_score: 78,
        risk_band: "critical",
        primary_threat: "Phishing / Credential Scam",
        summary: "High-risk signals",
        plain_language_explanation: "Test briefing",
        signal_breakdown: {
          text_scam_score: 60,
          url_risk_score: 72,
          media_manipulation_score: 0,
          misinformation_risk_score: 0,
        },
        uncertainty: {
          level: "moderate",
          confidence_low: 64,
          confidence_high: 92,
          margin: 14,
          what_we_know: ["URL flag"],
          what_is_uncertain: ["RDAP skipped"],
          limitations: ["No live fetch"],
        },
        evidence: [],
        highlights: [],
        url_signals: [],
        media_signal: null,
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
          notes: [],
        },
        next_steps: [],
        llm: { used: false, provider: null, model: null, note: "local" },
        recommended_vault_label: "Phishing (78/100)",
        analyzed_inputs: { text: true, url: true, media: false },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const app = createApp(config, undefined, undefined, undefined, undefined, {
    fetchImpl: stubFetch,
  });

  const statusRes = await request(app).get("/trust/status");
  assert.equal(statusRes.status, 200);
  assert.equal(statusRes.body.databaseConnected, false);
  assert.equal(statusRes.body.aiEngine.reachable, true);

  const authRes = await request(app).get("/auth/session");
  assert.equal(authRes.status, 503);
  assert.equal(authRes.body.error.code, "DATABASE_UNAVAILABLE");

  // Community starts clean; submit a report first then confirm /trust/analyze matches it
  const initialSummary = await request(app).get("/trust/community");
  assert.equal(initialSummary.status, 200);
  assert.equal(initialSummary.body.totalReports, 0);

  const reportSeed = await request(app)
    .post("/trust/community/report")
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .send({
      indicator: "https://hdfc-kyc-verify.support/login",
      category: "phishing_impersonation",
      note: "Reported phishing link",
    });
  assert.equal(reportSeed.status, 201);

  const scanRes = await request(app)
    .post("/trust/analyze")
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .send({
      text: "URGENT verify your OTP",
      url: "https://hdfc-kyc-verify.support/login",
    });
  assert.equal(scanRes.status, 200);
  assert.equal(scanRes.body.risk_score, 78);
  assert.equal(scanRes.body.gateway.engineStatus, "ok");
  assert.equal(scanRes.body.gateway.databaseConnected, false);
  assert.equal(scanRes.body.community_matches[0].matched, true);
  assert.equal(scanRes.body.community_matches[0].status, "community_reported");

  // Community lookup + report round-trip using privacy-preserving SHA3-256 hash
  const lookupBefore = await request(app)
    .post("/trust/community/lookup")
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .send({ indicator: "https://new-scam-shop.xyz/checkout" });
  assert.equal(lookupBefore.status, 200);
  assert.equal(lookupBefore.body.matched, false);

  const reportRes = await request(app)
    .post("/trust/community/report")
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .send({
      indicator: "https://new-scam-shop.xyz/checkout",
      category: "fake_ecommerce",
      note: "Took prepaid UPI and never shipped",
    });
  assert.equal(reportRes.status, 201);
  assert.equal(reportRes.body.record.reportCount, 1);

  const lookupAfter = await request(app)
    .post("/trust/community/lookup")
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .send({ indicator: "new-scam-shop.xyz" });
  assert.equal(lookupAfter.status, 200);
  assert.equal(lookupAfter.body.matched, true);
  assert.equal(lookupAfter.body.status, "community_reported");

  // Chrome extension origin allowed on /trust/* but denied on /auth/*
  const extTrust = await request(app)
    .get("/trust/community")
    .set("Origin", "chrome-extension://abcdefghijklmnop");
  assert.equal(extTrust.status, 200);
  assert.equal(
    extTrust.headers["access-control-allow-origin"],
    "chrome-extension://abcdefghijklmnop",
  );
  assert.equal(extTrust.headers["access-control-allow-credentials"], undefined);

  const extAuth = await request(app)
    .get("/auth/session")
    .set("Origin", "chrome-extension://abcdefghijklmnop");
  assert.equal(extAuth.status, 403);
});
