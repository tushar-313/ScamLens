import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { after, before, beforeEach, test } from "node:test";
import { Pool } from "pg";
import supertest from "supertest";
import { createApp } from "../src/app.js";
import {
  passwordHashParameters,
  hashPassword,
  verifyPassword,
} from "../src/auth/password.js";
import { AuthRepository } from "../src/auth/repository.js";
import { AuthService } from "../src/auth/service.js";
import { readConfig } from "../src/config/env.js";
import { runMigrations } from "../src/db/migrations.js";
import {
  requireKeySetupComplete,
  requireSession,
} from "../src/middleware/authorization.js";
import { VaultKeySetRepository } from "../src/vault/keyset-repository.js";
import { VaultRecordRepository } from "../src/vault/record-repository.js";

const databaseUrl = process.env.TEST_DATABASE_URL;
if (!databaseUrl || !new URL(databaseUrl).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a disposable *_test database");
const pool = new Pool({ connectionString: databaseUrl });
const origin = "http://127.0.0.1:5173";
const password = "a-long-disposable-test-password";

function setup(production = false) {
  const config = readConfig({
    DATABASE_URL: databaseUrl,
    NODE_ENV: production ? "production" : "test",
    FRONTEND_ORIGIN: production ? "https://vault.example.test" : origin,
  });
  const repository = new AuthRepository(pool);
  const service = new AuthService(repository);
  return {
    app: createApp(
      config,
      repository,
      service,
      new VaultKeySetRepository(pool),
      new VaultRecordRepository(pool),
    ),
    config,
    repository,
  };
}

async function register(
  app: ReturnType<typeof createApp>,
  address = "a@example.com",
) {
  return supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email: address, password });
}

before(async () => {
  await runMigrations(pool);
});
beforeEach(async () => {
  await pool.query("TRUNCATE users CASCADE");
});
after(async () => {
  await pool.end();
});

test("registration creates an immediately usable account without tokens", async () => {
  const { app } = setup();
  const first = await register(app, "  Alice@Example.COM ");
  const duplicate = await register(app, "alice@example.com");
  assert.equal(first.status, 202);
  assert.equal(duplicate.status, 202);
  assert.deepEqual(first.body, { status: "accepted" });
  assert.deepEqual(duplicate.body, first.body);
  const users = await pool.query<{
    email_normalized: string;
    password_hash: string;
    state: string;
  }>("SELECT email_normalized, password_hash, state FROM users");
  assert.equal(users.rowCount, 1);
  assert.equal(users.rows[0]?.email_normalized, "alice@example.com");
  assert.equal(users.rows[0]?.state, "registered");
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
  const tokenTable = await pool.query<{ table_name: string | null }>(
    "SELECT to_regclass('email_verification_tokens')::text AS table_name",
  );
  assert.equal(tokenTable.rows[0]?.table_name, null);
  const login = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "ALICE@example.com", password });
  assert.equal(login.status, 200);
  assert.equal(login.body.state, "registered");
});

test("sessions persist, expire, and revoke; vault gate still requires key setup", async () => {
  const { app, repository } = setup();
  app.get(
    "/test/ordinary",
    requireSession(repository, "aegis_session"),
    (_request, response) => response.sendStatus(204),
  );
  app.get(
    "/test/vault",
    requireSession(repository, "aegis_session"),
    requireKeySetupComplete,
    (_request, response) => response.sendStatus(204),
  );
  await register(app);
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
    .send({ email: "a@example.com", password });
  assert.equal(login.status, 200);
  const setCookie = login.headers["set-cookie"]?.[0] as string;
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.doesNotMatch(setCookie, /; Secure/);
  const cookie = setCookie.split(";")[0]!;
  assert.equal(
    (await supertest(app).get("/test/ordinary").set("Cookie", cookie)).status,
    204,
  );
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).status,
    403,
  );
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).body.error
      .code,
    "KEY_SETUP_REQUIRED",
  );
  assert.equal((await supertest(app).get("/test/vault")).status, 401);
  assert.equal(
    (await supertest(setup().app).get("/auth/session").set("Cookie", cookie))
      .body.state,
    "registered",
  );
  assert.equal(
    (
      await supertest(app)
        .get("/auth/session")
        .set("Cookie", `${cookie}; ${cookie}`)
    ).status,
    401,
  );
  // Exercise the existing gate directly; key-set transaction tests cover the transition.
  await pool.query("UPDATE users SET state = 'key-setup-complete'");
  assert.equal(
    (await supertest(app).get("/test/vault").set("Cookie", cookie)).status,
    204,
  );
  await assert.rejects(pool.query("UPDATE users SET state = 'registered'"));
  await pool.query(
    `UPDATE sessions SET created_at = now() - interval '2 days',
                         expires_at = now() - interval '1 second'`,
  );
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", cookie)).status,
    401,
  );
  const second = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email: "a@example.com", password });
  const secondCookie = (second.headers["set-cookie"]?.[0] as string).split(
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
  assert.equal(
    (await pool.query("SELECT id FROM sessions WHERE revoked_at IS NOT NULL"))
      .rowCount,
    1,
  );
});

test("old verification routes are gone; validation, Origin, and production cookie remain", async () => {
  const { app } = setup();
  for (const path of ["/auth/verify-email", "/auth/verification-resend"])
    assert.equal(
      (await supertest(app).post(path).set("Origin", origin).send({})).status,
      404,
    );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/register")
        .set("Origin", origin)
        .send({ email: "invalid", password })
    ).status,
    400,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/register")
        .set("Origin", origin)
        .send({ email: "a@example.com", password, state: "key-setup-complete" })
    ).status,
    400,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/register")
        .send({ email: "a@example.com", password })
    ).status,
    403,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/register")
        .set("Origin", "https://attacker.example")
        .send({ email: "a@example.com", password })
    ).status,
    403,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/login")
        .set("Origin", origin)
        .set("Content-Type", "text/plain")
        .send("not JSON")
    ).status,
    415,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/login")
        .set("Origin", origin)
        .set("Content-Type", "application/json")
        .send("{bad")
    ).status,
    400,
  );
  assert.equal(
    (
      await supertest(app)
        .post("/auth/register")
        .set("Origin", origin)
        .send({ email: "a@example.com", password: "x".repeat(9_000) })
    ).status,
    413,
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
});

test("registration and login remain rate limited", async () => {
  const { app } = setup();
  for (const [path, allowed] of [
    ["/auth/register", 5],
    ["/auth/login", 10],
  ] as const) {
    for (let index = 0; index < allowed; index++)
      assert.equal(
        (await supertest(app).post(path).set("Origin", origin).send({})).status,
        400,
      );
    const blocked = await supertest(app)
      .post(path)
      .set("Origin", origin)
      .send({});
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, "RATE_LIMITED");
  }
});

test("forward migration maps old states and preserves sessions", async () => {
  const schemaName = `auth_migration_${randomUUID().replace(/-/g, "")}`;
  await pool.query(`CREATE SCHEMA "${schemaName}"`);
  const legacyPool = new Pool({
    connectionString: databaseUrl,
    options: `-c search_path=${schemaName}`,
  });
  try {
    const legacySql = await readFile(
      new URL("../migrations/001_auth.sql", import.meta.url),
      "utf8",
    );
    await legacyPool.query(legacySql);
    await legacyPool.query(
      `CREATE TABLE schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`,
    );
    await legacyPool.query(
      "INSERT INTO schema_migrations(name, sha256) VALUES ($1, $2)",
      ["001_auth.sql", createHash("sha256").update(legacySql).digest("hex")],
    );
    const hash = await hashPassword(password);
    const ids = [randomUUID(), randomUUID(), randomUUID()];
    for (const [index, state] of [
      "pending",
      "verified",
      "key-setup-complete",
    ].entries())
      await legacyPool.query(
        "INSERT INTO users(id, email_normalized, password_hash, state) VALUES ($1, $2, $3, $4)",
        [ids[index], `legacy${index}@example.com`, hash, state],
      );
    await legacyPool.query(
      `INSERT INTO email_verification_tokens(id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + interval '15 minutes')`,
      [randomUUID(), ids[0], randomBytes(32)],
    );
    await legacyPool.query(
      `INSERT INTO sessions(id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + interval '1 day')`,
      [randomUUID(), ids[0], randomBytes(32)],
    );
    await runMigrations(legacyPool);
    await runMigrations(legacyPool);
    const states = await legacyPool.query<{ state: string }>(
      "SELECT state FROM users ORDER BY email_normalized",
    );
    assert.deepEqual(
      states.rows.map((row) => row.state),
      ["registered", "registered", "key-setup-complete"],
    );
    assert.equal(
      (await legacyPool.query("SELECT id FROM sessions")).rowCount,
      1,
    );
    const removed = await legacyPool.query<{ table_name: string | null }>(
      "SELECT to_regclass('email_verification_tokens')::text AS table_name",
    );
    assert.equal(removed.rows[0]?.table_name, null);
    await assert.rejects(
      legacyPool.query("UPDATE users SET state = 'pending'"),
    );
  } finally {
    await legacyPool.end();
    await pool.query(`DROP SCHEMA "${schemaName}" CASCADE`);
  }
});
