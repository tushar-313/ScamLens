import assert from "node:assert/strict";
import { test } from "node:test";
import { CommunityTrustStore } from "../src/trust/community-store.js";
import { analyzeUrlSignals } from "../src/trust/url-signals.js";
import { extractMediaSignal } from "../src/trust/media-signals.js";
import { callAnalyzeEngine } from "../src/trust/engine-client.js";

test("anonymous report repetition never establishes verification", () => {
  const store = new CommunityTrustStore();
  for (let n = 0; n < 10; n++)
    store.report({
      indicator: "example.com",
      category: "phishing_impersonation",
    });
  assert.equal(store.lookup("example.com").status, "community_reported");
  assert.equal(store.lookup("example.com").record?.verifiedCount, 0);
});

test("RDAP does not follow redirects or mistake updates for registration", async () => {
  let redirect: RequestRedirect | undefined;
  const stub: typeof fetch = async (_url, options) => {
    redirect = options?.redirect;
    return Response.json({
      events: [
        { eventAction: "last changed", eventDate: new Date().toISOString() },
      ],
    });
  };
  const [signal] = await analyzeUrlSignals(["https://example.com"], {
    enableRdap: true,
    fetchImpl: stub,
  });
  assert.equal(redirect, "error");
  assert.equal(signal?.domain_age_days, null);
});

test("private and IP URLs are inspected without network requests", async () => {
  const stub: typeof fetch = async () => {
    throw new Error("must not fetch");
  };
  const signals = await analyzeUrlSignals(
    [
      "http://127.0.0.1",
      "http://[::1]",
      "http://169.254.169.254",
      "http://service.internal",
    ],
    { enableRdap: true, fetchImpl: stub },
  );
  assert.ok(signals.every((s) => s.rdap_status === "not_applicable"));
});

test("non-image and malformed base64 uploads are rejected", () => {
  for (const base64_data of [
    "%%%AAAA",
    Buffer.from("%PDF-1.7").toString("base64"),
    Buffer.from("not an image").toString("base64"),
  ]) {
    assert.equal(extractMediaSignal({ base64_data }), null);
  }
});

test("malformed engine success becomes an explicitly incomplete scan", async () => {
  const result = await callAnalyzeEngine(
    "http://engine",
    { text: "Share your OTP now", url_signals: [] },
    async () => Response.json({ risk_score: 0 }),
  );
  assert.equal(result.engineStatus, "degraded");
  assert.match(String(result.result.primary_threat), /Incomplete/);
  assert.deepEqual(result.result.analyzed_inputs, {
    text: false,
    url: false,
    media: false,
  });
});

test("empty optional database configuration permits stateless startup", async () => {
  const { readConfig } = await import("../src/config/env.js");
  assert.equal(readConfig({ DATABASE_URL: "" }).DATABASE_URL, undefined);
});

test("gateway enforces origins, input limits, unsupported schemes and rate limits", async () => {
  const { default: request } = await import("supertest");
  const { createApp } = await import("../src/app.js");
  const { readConfig } = await import("../src/config/env.js");
  const origin = "http://127.0.0.1:5173";
  const app = createApp(
    readConfig({ ENABLE_RDAP_LOOKUP: "false" }),
    undefined,
    undefined,
    undefined,
    undefined,
    {
      fetchImpl: async () => {
        throw new Error("offline");
      },
    },
  );
  assert.equal(
    (await request(app).post("/trust/analyze").send({ text: "hello" })).status,
    403,
  );
  assert.equal(
    (
      await request(app)
        .post("/trust/analyze")
        .set("Origin", "https://evil.example")
        .send({ text: "hello" })
    ).status,
    403,
  );
  for (const url of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "https://",
    "not a url",
  ]) {
    assert.equal(
      (
        await request(app)
          .post("/trust/analyze")
          .set("Origin", origin)
          .send({ url })
      ).status,
      400,
    );
  }
  assert.equal(
    (
      await request(app)
        .post("/trust/analyze")
        .set("Origin", origin)
        .send({ text: "x".repeat(20_001) })
    ).status,
    400,
  );
  assert.equal(
    (
      await request(app)
        .post("/trust/analyze")
        .set("Origin", origin)
        .send({ text: "x".repeat(7 * 1024 * 1024) })
    ).status,
    413,
  );
  for (let n = 0; n < 60; n++)
    await request(app)
      .post("/trust/analyze")
      .set("Origin", origin)
      .send({ text: "hello" });
  const limited = await request(app)
    .post("/trust/analyze")
    .set("Origin", origin)
    .send({ text: "hello" });
  assert.equal(limited.status, 429);
  assert.equal(limited.headers["cache-control"], "no-store");
});
