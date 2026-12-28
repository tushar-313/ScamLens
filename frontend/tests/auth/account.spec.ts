import { randomUUID } from "node:crypto";
import { readFile, readdir, unlink } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";

const mailDirectory = resolve(process.cwd(), "../backend/.dev-mail");

async function findVerificationMessage(
  email: string,
): Promise<string | undefined> {
  const files = await readdir(mailDirectory).catch(() => [] as string[]);
  for (const file of files) {
    const path = resolve(mailDirectory, file);
    const contents = await readFile(path, "utf8");
    if (contents.includes(`To: ${email}\n`)) return path;
  }
  return undefined;
}

test("register, verify, sign in, and revoke the session", async ({ page }) => {
  const email = `browser-${randomUUID()}@example.test`;
  const password = `disposable-${randomUUID()}-password`;
  let mailPath: string | undefined;
  try {
    await page.goto("/");
    await page.getByRole("button", { name: "Register" }).click();
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByRole("status")).toContainText("verification email");
    await expect
      .poll(async () => findVerificationMessage(email), { timeout: 10_000 })
      .toBeTruthy();
    mailPath = await findVerificationMessage(email);
    if (!mailPath) throw new Error("Verification message missing");
    const message = await readFile(mailPath, "utf8");
    const match = /#token=([A-Za-z0-9_-]{43})/.exec(message);
    if (!match) throw new Error("Verification token missing");
    // The browser consumes and removes the fragment; no token reaches the API URL.
    await page.evaluate(
      (token) => window.location.assign(`/verify-email#token=${token}`),
      match[1],
    );
    await expect(page.getByRole("status")).toContainText("Email verified");
    await expect(page).toHaveURL("http://127.0.0.1:4174/verify-email");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page
      .getByRole("button", { name: "Sign in", exact: true })
      .last()
      .click();
    await expect(
      page.getByText("Email verified. Vault key setup is not available yet."),
    ).toBeVisible();
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("status")).toContainText("Signed out");
    await page.reload();
    await expect(
      page.getByRole("button", { name: "Create account" }),
    ).not.toBeVisible();
    await expect(page.getByLabel("Email")).toBeVisible();
  } finally {
    if (mailPath) await unlink(mailPath).catch(() => undefined);
  }
});
