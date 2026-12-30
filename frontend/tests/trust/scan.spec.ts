import { expect, test } from "@playwright/test";

const origin = "http://127.0.0.1:4175";
const api = "http://127.0.0.1:4312";
const png = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=",
  "base64",
);

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await page
    .getByRole("button", { name: "Open workspace", exact: true })
    .first()
    .click();
});

test("real text and URL analysis, evidence, safe rendering, and mobile layout", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page
    .locator("#scan-text")
    .fill(
      "😀 FINAL NOTICE: Share your OTP immediately. <img src=x onerror=alert(1)>",
    );
  await page.locator("#scan-url").fill("https://paypal-login.example/login");
  const response = page.waitForResponse((r) =>
    r.url().endsWith("/trust/analyze"),
  );
  await page.getByRole("button", { name: "Run inspection" }).click();
  const body = await (await response).json();
  expect(body.gateway.engineStatus).toBe("ok");
  expect(body.risk_score).toBeGreaterThanOrEqual(45);
  expect(body.evidence.length).toBeGreaterThan(0);
  await expect(page.getByText(/^Heuristic range \d/)).toBeVisible();
  expect(await page.locator("mark").allTextContents()).toContain("OTP");
  expect(errors).toEqual([]);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  ).toBe(true);
});

test("real image upload produces ELA; invalid replacement clears stale upload", async ({
  page,
}) => {
  await page
    .locator('input[type="file"]')
    .first()
    .setInputFiles({ name: "pixel.png", mimeType: "image/png", buffer: png });
  await expect(page.getByAltText("Uploaded media preview")).toBeVisible();
  const response = page.waitForResponse((r) =>
    r.url().endsWith("/trust/analyze"),
  );
  await page.getByRole("button", { name: /Run inspection/i }).click();
  const body = await (await response).json();
  expect(body.gateway.engineStatus).toBe("ok");
  expect(body.media_forensics.ela_performed).toBe(true);
  await page
    .locator('input[type="file"]')
    .first()
    .setInputFiles({
      name: "bad.pdf",
      mimeType: "application/pdf",
      buffer: Buffer.from("%PDF"),
    });
  await expect(page.getByRole("alert")).toContainText("Choose a PNG");
  await expect(page.getByAltText("Uploaded media preview")).toHaveCount(0);
});

test("API invalid inputs, benign message, UPI, and community workflow", async ({
  request,
}) => {
  const send = (data: unknown) =>
    request.post(`${api}/trust/analyze`, { headers: { Origin: origin }, data });
  expect((await send({ text: " " })).status()).toBe(400);
  expect((await send({ text: "x".repeat(20_001) })).status()).toBe(400);
  expect(
    (
      await send({
        media: { base64_data: png.subarray(0, 20).toString("base64") },
      })
    ).status(),
  ).toBe(400);
  const benign = await (
    await send({ text: "Lunch at noon tomorrow?", url: "https://example.com" })
  ).json();
  expect(benign.risk_score).toBe(0);
  const upi = await (
    await send({
      text: "Scan to claim your refund",
      url: "upi://pay?pa=refund@ybl&am=5000",
      source_channel: "qr",
    })
  ).json();
  expect(upi.upi_signals).toHaveLength(1);
  const reported = await request.post(`${api}/trust/community/report`, {
    headers: { Origin: origin },
    data: { indicator: "example.test", category: "phishing_impersonation" },
  });
  expect(reported.status()).toBe(201);
  const lookup = await request.post(`${api}/trust/community/lookup`, {
    headers: { Origin: origin },
    data: { indicator: "example.test" },
  });
  expect((await lookup.json()).status).toBe("community_reported");
});

test("QR image decodes locally and submits the real URL", async ({ page }) => {
  await page.getByRole("button", { name: "Decode QR image" }).click();
  const response = page.waitForResponse((r) =>
    r.url().endsWith("/trust/analyze"),
  );
  await page
    .locator('input[accept="image/png,image/jpeg,image/webp"]')
    .setInputFiles("tests/trust/example-qr.png");
  const body = await (await response).json();
  expect(body.gateway.engineStatus).toBe("ok");
  expect(body.url_signals[0].host).toBe("example.com");
  await expect(page.locator("#scan-url")).toHaveValue("https://example.com");
});

test("network failure clears old briefing and supports retry", async ({
  page,
}) => {
  await page.locator("#scan-text").fill("Hello, lunch tomorrow?");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await expect(page.getByText(/^Heuristic range \d/)).toBeVisible();
  await page.route("**/trust/analyze", (route) => route.abort());
  await page.getByRole("button", { name: "Run inspection" }).click();
  await expect(page.getByRole("alert")).toContainText("Please retry");
  await expect(page.getByText(/^Heuristic range \d/)).toHaveCount(0);
  await page.unroute("**/trust/analyze");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await expect(page.getByText(/^Heuristic range \d/)).toBeVisible();
});

test("scan briefing exports a locally verifiable proof", async ({ page }) => {
  await page.locator("#scan-text").fill("Lunch tomorrow?");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByRole("button", { name: "Sign proof", exact: true }).click();
  await expect(
    page.getByText("SHA3-256 digest and ML-DSA-65 signature verified offline."),
  ).toBeVisible();
  const proof = JSON.parse(
    await page.getByLabel("Proof envelope").inputValue(),
  );
  expect(proof.payload.risk_score).toBe(0);
  await page.getByRole("button", { name: "Verify offline" }).click();
  await expect(
    page.getByText("SHA3-256 digest and ML-DSA-65 signature verified offline."),
  ).toBeVisible();
});
