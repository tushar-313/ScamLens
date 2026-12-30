import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";

test("register, sign in immediately, and revoke the session", async ({
  page,
}) => {
  const email = `browser-${randomUUID()}@example.test`;
  const password = `disposable-${randomUUID()}-password`;

  await page.goto("/");
  await page
    .getByRole("button", { name: "PQC Vault", exact: true })
    .first()
    .click();
  await page.getByRole("button", { name: "Register" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("status")).toContainText("sign in now");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page
    .getByRole("button", { name: "Sign in", exact: true })
    .last()
    .click();
  await expect(
    page.getByText(
      "Account registered. Complete key setup to unlock the vault.",
    ),
  ).toBeVisible();
  await page.reload();
  await page
    .getByRole("button", { name: "PQC Vault", exact: true })
    .first()
    .click();
  await expect(
    page.getByText(
      "Account registered. Complete key setup to unlock the vault.",
    ),
  ).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("status")).toContainText("Signed out");
  await page.reload();
  await page
    .getByRole("button", { name: "PQC Vault", exact: true })
    .first()
    .click();
  await expect(page.getByLabel("Email")).toBeVisible();
});
