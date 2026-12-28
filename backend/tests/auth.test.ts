import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { Pool } from "pg";
import supertest from "supertest";
import { createApp } from "../src/app.js";
import {
  createMailProvider,
  type VerificationMailProvider,
} from "../src/auth/mail.js";
import {
  passwordHashParameters,
  verifyPassword,
} from "../src/auth/password.js";
import { AuthRepository } from "../src/auth/repository.js";
import { AuthService } from "../src/auth/service.js";
import { newOpaqueToken } from "../src/auth/tokens.js";
import { readConfig } from "../src/config/env.js";
import {
  requireKeySetupComplete,
  requireSession,
  requireVerified,
} from "../src/middleware/authorization.js";
import { runMigrations } from "../src/db/migrations.js";

const databaseUrl = process.env.TEST_DATABASE_URL;
if (!databaseUrl || !new URL(databaseUrl).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a disposable *_test database");
const pool = new Pool({ connectionString: databaseUrl });
const origin = "http://127.0.0.1:5173";

class CapturingMail implements VerificationMailProvider {
  sent: Array<{ email: string; token: string }> = [];
  async sendVerification(email: string, token: string): Promise<void> {
    this.sent.push({ email, token });
  }
}

function setup(production = false) {
  const mail = new CapturingMail();
  const config = readConfig({
    DATABASE_URL: databaseUrl,
    NODE_ENV: production ? "production" : "test",
    FRONTEND_ORIGIN: production ? "https://vault.example.test" : origin,
    MAIL_PROVIDER: production ? "smtp" : "dev",
    SMTP_HOST: production ? "smtp.example.test" : undefined,
    SMTP_PORT: production ? "587" : undefined,
    SMTP_FROM: production ? "vault@example.test" : undefined,
  });
  const repository = new AuthRepository(pool);
  const service = new AuthService(repository, mail);
  const app = createApp(config, repository, service);
  return { app, mail, config };
}

const password = "a-long-disposable-test-password";

before(async () => {
  await runMigrations(pool);
});
beforeEach(async () => {
  await pool.query("TRUNCATE users CASCADE");
});
after(async () => {
  await pool.end();
});

test("registration normalizes email, hashes password, and hides duplicate status", async () => {
  const { app, mail } = setup();
  const first = await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "  Alice@Example.COM ", password });
  assert.equal(first.status, 202);
  assert.deepEqual(first.body, { status: "accepted" });
  const duplicate = await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "alice@example.com", password });
  assert.equal(duplicate.status, 202);
  assert.deepEqual(duplicate.body, first.body);
  assert.equal(mail.sent.length, 1);
  const users = await pool.query<{
    email_normalized: string;
    password_hash: string;
    state: string;
  }>("SELECT email_normalized, password_hash, state FROM users");
  assert.equal(users.rowCount, 1);
  assert.equal(users.rows[0]?.email_normalized, "alice@example.com");
  assert.equal(users.rows[0]?.state, "pending");
  assert.match(
    users.rows[0]?.password_hash ?? "",
    /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/,
  );
  assert.equal(passwordHashParameters.memoryCost, 19_456);
  assert.equal(
    await verifyPassword(users.rows[0]!.password_hash, password),
    true,
  );
  assert.equal(
    await verifyPassword(users.rows[0]!.password_hash, "wrong"),
    false,
  );
  const tokens = await pool.query<{ token_hash: Buffer }>(
    "SELECT token_hash FROM email_verification_tokens",
  );
  assert.equal(tokens.rows[0]?.token_hash.length, 32);
  assert.equal(
    tokens.rows[0]?.token_hash.toString("utf8").includes(mail.sent[0]!.token),
    false,
  );
});

test("verification rejects invalid, expired, replaced, and reused tokens", async () => {
  const { app, mail } = setup();
  await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "a@example.com", password });
  const firstToken = mail.sent[0]!.token;
  const invalid = await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: newOpaqueToken() });
  assert.equal(invalid.status, 400);
  await pool.query(
    `UPDATE email_verification_tokens
     SET created_at = now() - interval '1 hour',
         expires_at = now() - interval '1 second'`,
  );
  const expired = await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: firstToken });
  assert.equal(expired.status, 400);
  const resend = await supertest(app)
    .post("/auth/verification-resend")
    .set("Origin", origin)
    .send({ email: "A@EXAMPLE.COM" });
  assert.equal(resend.status, 202);
  assert.equal(mail.sent.length, 2);
  const old = await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: firstToken });
  assert.equal(old.status, 400);
  const secondToken = mail.sent[1]!.token;
  const valid = await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: secondToken });
  assert.equal(valid.status, 200);
  assert.deepEqual(valid.body, { state: "verified" });
  const reused = await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: secondToken });
  assert.equal(reused.status, 400);
  const noResend = await supertest(app)
    .post("/auth/verification-resend")
    .set("Origin", origin)
    .send({ email: "a@example.com" });
  assert.equal(noResend.status, 202);
  assert.equal(mail.sent.length, 2);
});

test("concurrent verification requests consume a token once", async () => {
  const { app, mail } = setup();
  await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "a@example.com", password });
  const token = mail.sent[0]!.token;
  const results = await Promise.all([
    supertest(app)
      .post("/auth/verify-email")
      .set("Origin", origin)
      .send({ token }),
    supertest(app)
      .post("/auth/verify-email")
      .set("Origin", origin)
      .send({ token }),
  ]);
  assert.deepEqual(results.map((result) => result.status).sort(), [200, 400]);
});

test("login, live state checks, session expiry, and logout", async () => {
  const { app, mail } = setup();
  const repository = new AuthRepository(pool);
  const name = "aegis_session";
  app.get(
    "/test/verified",
    requireSession(repository, name),
    requireVerified,
    (_request, response) => response.sendStatus(204),
  );
  app.get(
    "/test/vault",
    requireSession(repository, name),
    requireKeySetupComplete,
    (_request, response) => response.sendStatus(204),
  );
  await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "a@example.com", password });
  const wrong = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "a@example.com", password: "wrong" });
  const unknown = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "missing@example.com", password: "wrong" });
  assert.equal(wrong.status, 401);
  assert.deepEqual(unknown.body, wrong.body);
  const login = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "A@EXAMPLE.COM", password });
  assert.equal(login.status, 200);
  assert.equal(login.body.state, "pending");
  const setCookie = login.headers["set-cookie"]?.[0] as string;
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.doesNotMatch(setCookie, /; Secure/);
  const cookie = setCookie.split(";")[0]!;
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", cookie)).status,
    200,
  );
  assert.equal(
    (
      await supertest(app)
        .get("/auth/session")
        .set("Cookie", `${cookie}; ${cookie}`)
    ).status,
    401,
  );
  const secondApp = setup().app;
  assert.equal(
    (await supertest(secondApp).get("/auth/session").set("Cookie", cookie))
      .status,
    200,
  );
  assert.equal(
    (await supertest(app).get("/test/verified").set("Cookie", cookie)).status,
    403,
  );
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).status,
    403,
  );
  await supertest(app)
    .post("/auth/verify-email")
    .set("Origin", origin)
    .send({ token: mail.sent[0]!.token });
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", cookie)).body
      .state,
    "verified",
  );
  assert.equal(
    (await supertest(app).get("/test/verified").set("Cookie", cookie)).status,
    204,
  );
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).status,
    403,
  );
  await pool.query("UPDATE users SET state = 'key-setup-complete'");
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).status,
    204,
  );
  await pool.query(
    `UPDATE sessions
     SET created_at = now() - interval '2 days',
         expires_at = now() - interval '1 second'`,
  );
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", cookie)).status,
    401,
  );
  const secondLogin = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "a@example.com", password });
  const secondCookie = (secondLogin.headers["set-cookie"]?.[0] as string).split(
    ";",
  )[0]!;
  const logout = await supertest(app)
    .post("/auth/logout")
    .set("Origin", origin)
    .set("Cookie", secondCookie)
    .send({});
  assert.equal(logout.status, 204);
  assert.match(
    logout.headers["set-cookie"]?.[0] as string,
    /Expires=Thu, 01 Jan 1970 00:00:00 GMT/,
  );
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", secondCookie))
      .status,
    401,
  );
  const revoked = await pool.query(
    "SELECT id FROM sessions WHERE revoked_at IS NOT NULL",
  );
  assert.equal(revoked.rowCount, 1);
});

test("validation, origin checks, lifecycle constraint, and production cookie", async () => {
  const { app } = setup();
  const malformed = await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "invalid", password });
  assert.equal(malformed.status, 400);
  const statusInjection = await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "a@example.com", password, state: "key-setup-complete" });
  assert.equal(statusInjection.status, 400);
  const noOrigin = await supertest(app)
    .post("/auth/register")
    .send({ email: "a@example.com", password });
  assert.equal(noOrigin.status, 403);
  const wrongOrigin = await supertest(app)
    .post("/auth/register")
    .set("Origin", "https://attacker.example")
    .send({ email: "a@example.com", password });
  assert.equal(wrongOrigin.status, 403);
  const badJson = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .set("Content-Type", "application/json")
    .send("{bad");
  assert.equal(badJson.status, 400);
  const unknownRoute = await supertest(app).get("/auth/not-found");
  assert.equal(unknownRoute.status, 404);
  assert.deepEqual(unknownRoute.body, {
    error: { code: "NOT_FOUND", message: "Not found" },
  });
  const wrongContentType = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .set("Content-Type", "text/plain")
    .send("not JSON");
  assert.equal(wrongContentType.status, 415);
  const oversized = await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: "a@example.com", password: "x".repeat(9_000) });
  assert.equal(oversized.status, 413);
  assert.throws(() =>
    readConfig({
      DATABASE_URL: databaseUrl,
      NODE_ENV: "production",
      FRONTEND_ORIGIN: "https://vault.example.test",
      MAIL_PROVIDER: "dev",
    }),
  );
  const production = setup(true);
  await supertest(production.app)
    .post("/auth/register")
    .set("Origin", production.config.FRONTEND_ORIGIN)
    .send({ email: "a@example.com", password });
  const login = await supertest(production.app)
    .post("/auth/login")
    .set("Origin", production.config.FRONTEND_ORIGIN)
    .send({ email: "a@example.com", password });
  assert.equal(login.status, 200);
  assert.match(
    login.headers["set-cookie"]?.[0] as string,
    /__Host-aegis_session=/,
  );
  assert.match(login.headers["set-cookie"]?.[0] as string, /; Secure/);
  await assert.rejects(
    pool.query("UPDATE users SET state = 'key-setup-complete'"),
  );
});

test("registration, login, verification, and resend are rate limited", async () => {
  const { app } = setup();
  const cases = [
    { path: "/auth/register", allowed: 5 },
    { path: "/auth/login", allowed: 10 },
    { path: "/auth/verify-email", allowed: 10 },
    { path: "/auth/verification-resend", allowed: 3 },
  ];
  for (const item of cases) {
    for (let index = 0; index < item.allowed; index++) {
      const response = await supertest(app)
        .post(item.path)
        .set("Origin", origin)
        .send({});
      assert.equal(response.status, 400);
    }
    const blocked = await supertest(app)
      .post(item.path)
      .set("Origin", origin)
      .send({});
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, "RATE_LIMITED");
  }
});

test("development mail adapter writes a private outbox file, never a log", async () => {
  const directory = await mkdtemp(join(tmpdir(), "aegis-mail-test-"));
  try {
    const config = readConfig({
      DATABASE_URL: databaseUrl,
      NODE_ENV: "test",
      FRONTEND_ORIGIN: origin,
      MAIL_PROVIDER: "dev",
      DEV_MAIL_DIR: directory,
    });
    const provider = createMailProvider(config);
    const token = newOpaqueToken();
    await provider.sendVerification("a@example.com", token);
    const files = await readdir(directory);
    assert.equal(files.length, 1);
    const path = join(directory, files[0]!);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.match(await readFile(path, "utf8"), /verify-email#token=/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("mail failure keeps registration and resend responses generic", async () => {
  const config = readConfig({
    DATABASE_URL: databaseUrl,
    NODE_ENV: "test",
    FRONTEND_ORIGIN: origin,
    MAIL_PROVIDER: "dev",
  });
  const repository = new AuthRepository(pool);
  const service = new AuthService(repository, {
    async sendVerification() {
      throw new Error("provider failure");
    },
  });
  const app = createApp(config, repository, service);
  const messages: string[] = [];
  const previous = console.error;
  console.error = (...args: unknown[]) => {
    messages.push(args.map(String).join(" "));
  };
  try {
    const first = await supertest(app)
      .post("/auth/register")
      .set("Origin", origin)
      .send({ email: "a@example.com", password });
    const duplicate = await supertest(app)
      .post("/auth/register")
      .set("Origin", origin)
      .send({ email: "a@example.com", password });
    const resend = await supertest(app)
      .post("/auth/verification-resend")
      .set("Origin", origin)
      .send({ email: "a@example.com" });
    const unknown = await supertest(app)
      .post("/auth/verification-resend")
      .set("Origin", origin)
      .send({ email: "unknown@example.com" });
    for (const response of [first, duplicate, resend, unknown]) {
      assert.equal(response.status, 202);
      assert.deepEqual(response.body, { status: "accepted" });
    }
    assert.deepEqual(messages, [
      "Verification delivery failed",
      "Verification delivery failed",
    ]);
  } finally {
    console.error = previous;
  }
});
