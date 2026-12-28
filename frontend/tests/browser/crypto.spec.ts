import { expect, test } from "@playwright/test";

const cases = [
  "secure-context",
  "mnemonic",
  "kem",
  "hkdf-aes",
  "cbor-sign-record",
  "v1-fixture",
  "rejection",
] as const;

for (const name of cases) {
  test(name, async ({ page }) => {
    await page.goto("/tests/browser/crypto.html");
    await page.waitForFunction(() => Boolean(window.__aegisCryptoChecks));
    expect(
      await page.evaluate(
        (caseName) => window.__aegisCryptoChecks.run(caseName),
        name,
      ),
    ).toBe(true);
  });
}

test("non-loopback HTTP is not a secure context", async ({ page }) => {
  await page.route("http://aegis.invalid/", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: "<!doctype html><title>context check</title>",
    }),
  );
  await page.goto("http://aegis.invalid/");
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  expect(await page.evaluate(() => typeof crypto.subtle)).toBe("undefined");
});
