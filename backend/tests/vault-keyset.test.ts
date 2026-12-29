import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { after, before, beforeEach, test } from "node:test";
import { Pool } from "pg";
import supertest from "supertest";
import { createApp } from "../src/app.js";
import { AuthRepository } from "../src/auth/repository.js";
import { AuthService } from "../src/auth/service.js";
import { readConfig } from "../src/config/env.js";
import { runMigrations } from "../src/db/migrations.js";
import {
  bytesToUuid,
  encodeBase64Url,
  publicFingerprint,
  uuidToBytes,
} from "../src/vault/keyset-format.js";
import { VaultKeySetRepository } from "../src/vault/keyset-repository.js";
import { VaultRecordRepository } from "../src/vault/record-repository.js";

const databaseUrl = process.env.TEST_DATABASE_URL;
if (!databaseUrl || !new URL(databaseUrl).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a disposable *_test database");
const schemaName = `vault_test_${randomUUID().replaceAll("-", "")}`;
const adminPool = new Pool({ connectionString: databaseUrl });
const pool = new Pool({
  connectionString: databaseUrl,
  options: `-c search_path=${schemaName}`,
});
const origin = "http://127.0.0.1:5173";
const password = "disposable-keyset-test-password";

function setup() {
  const config = readConfig({
    DATABASE_URL: databaseUrl,
    NODE_ENV: "test",
    FRONTEND_ORIGIN: origin,
  });
  const auth = new AuthRepository(pool);
  return createApp(
    config,
    auth,
    new AuthService(auth),
    new VaultKeySetRepository(pool),
    new VaultRecordRepository(pool),
  );
}

function payload() {
  const kemPublicKey = randomBytes(1184);
  const dsaPublicKey = randomBytes(1952);
  const fingerprint = encodeBase64Url(
    publicFingerprint(kemPublicKey, dsaPublicKey),
  );
  const keySetId = randomUUID();
  return {
    schemaVersion: 1,
    keySetId,
    kemPublicKey: encodeBase64Url(kemPublicKey),
    dsaPublicKey: encodeBase64Url(dsaPublicKey),
    fingerprintSha3_256: fingerprint,
    recoveryEnvelope: {
      schemaVersion: 1,
      keySetId,
      fingerprintSha3_256: fingerprint,
      salt: encodeBase64Url(randomBytes(32)),
      nonce: encodeBase64Url(randomBytes(12)),
      ciphertextAndTag: encodeBase64Url(randomBytes(9_611)),
    },
  };
}

async function session(
  app: ReturnType<typeof createApp>,
  email = "vault@example.com",
) {
  await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email, password });
  const login = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email, password });
  assert.equal(login.status, 200);
  return (login.headers["set-cookie"]?.[0] as string).split(";")[0]!;
}

function post(app: ReturnType<typeof createApp>, cookie: string, body: object) {
  return supertest(app)
    .post("/vault/keyset")
    .set("Origin", origin)
    .set("Cookie", cookie)
    .send(body);
}

before(async () => {
  await adminPool.query(`CREATE SCHEMA "${schemaName}"`);
  await runMigrations(pool);
});
beforeEach(async () => {
  await pool.query("TRUNCATE users CASCADE");
});
after(async () => {
  await pool.end();
  await adminPool.query(`DROP SCHEMA "${schemaName}" CASCADE`);
  await adminPool.end();
});

test("backend fingerprint matches the independently generated frontend fixture", async () => {
  const fixture = JSON.parse(
    await readFile(
      new URL(
        "../../frontend/src/lib/crypto/vectors/v1-independent.json",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    kemPublicKeyHex: string;
    dsaPublicKeyHex: string;
    fingerprintHex: string;
  };
  assert.equal(
    publicFingerprint(
      Buffer.from(fixture.kemPublicKeyHex, "hex"),
      Buffer.from(fixture.dsaPublicKeyHex, "hex"),
    ).toString("hex"),
    fixture.fingerprintHex,
  );
  const bytes = Buffer.from("00112233445566778899aabbccddeeff", "hex");
  assert.deepEqual(uuidToBytes(bytesToUuid(bytes)), bytes);
});

test("registration stores only encrypted/public fields and changes account state", async () => {
  const app = setup();
  const cookie = await session(app);
  const body = payload();
  const created = await post(app, cookie, body);
  assert.equal(created.status, 201);
  assert.equal(created.headers["cache-control"], "no-store");
  assert.deepEqual(created.body, {
    keySetId: body.keySetId,
    fingerprintSha3_256: body.fingerprintSha3_256,
    state: "key-setup-complete",
  });
  const account = await pool.query<{ state: string }>(
    "SELECT state FROM users",
  );
  assert.equal(account.rows[0]?.state, "key-setup-complete");
  const stored = await pool.query<{
    kem_public_key: Buffer;
    recovery_ciphertext: Buffer;
  }>("SELECT kem_public_key, recovery_ciphertext FROM vault_keysets");
  assert.equal(stored.rowCount, 1);
  assert.deepEqual(
    stored.rows[0]?.kem_public_key,
    Buffer.from(body.kemPublicKey, "base64url"),
  );
  assert.deepEqual(
    stored.rows[0]?.recovery_ciphertext,
    Buffer.from(body.recoveryEnvelope.ciphertextAndTag, "base64url"),
  );
  const retrieved = await supertest(app)
    .get("/vault/keyset")
    .set("Cookie", cookie);
  assert.equal(retrieved.status, 200);
  assert.equal(retrieved.headers["cache-control"], "no-store");
  assert.deepEqual(
    { ...retrieved.body, createdAt: undefined },
    { ...body, createdAt: undefined },
  );
  assert.match(retrieved.body.createdAt, /^\d{4}-\d\d-\d\dT/);
  const trailingSlash = await supertest(app)
    .get("/vault/keyset/")
    .set("Cookie", cookie);
  assert.equal(trailingSlash.status, 200);
  assert.equal(trailingSlash.headers["cache-control"], "no-store");
  assert.equal(
    (await supertest(app).get("/auth/session").set("Cookie", cookie)).body
      .state,
    "key-setup-complete",
  );
});

test("missing and expired sessions are rejected; GET requires setup", async () => {
  const app = setup();
  const body = payload();
  assert.equal((await post(app, "missing=token", body)).status, 401);
  assert.equal((await supertest(app).get("/vault/keyset")).status, 401);
  const cookie = await session(app);
  const beforeSetup = await supertest(app)
    .get("/vault/keyset")
    .set("Cookie", cookie);
  assert.equal(beforeSetup.status, 403);
  assert.equal(beforeSetup.body.error.code, "KEY_SETUP_REQUIRED");
  await pool.query(`UPDATE sessions
    SET created_at = now() - interval '2 days',
        expires_at = now() - interval '1 second'`);
  assert.equal((await post(app, cookie, body)).status, 401);
  assert.equal(
    (await supertest(app).get("/vault/keyset").set("Cookie", cookie)).status,
    401,
  );
});

test("strict JSON, Base64URL, size, version, ID, and fingerprint validation", async () => {
  const app = setup();
  const cookie = await session(app);
  const valid = payload();
  const variants: object[] = [
    { ...valid, unexpected: "field" },
    { ...valid, userId: randomUUID() },
    { ...valid, schemaVersion: 2 },
    { ...valid, kemPublicKey: valid.kemPublicKey.slice(1) },
    { ...valid, dsaPublicKey: valid.dsaPublicKey + "=" },
    { ...valid, fingerprintSha3_256: valid.fingerprintSha3_256 + " " },
    { ...valid, fingerprintSha3_256: "!" + valid.fingerprintSha3_256.slice(1) },
    { ...valid, fingerprintSha3_256: encodeBase64Url(randomBytes(32)) },
    {
      ...valid,
      recoveryEnvelope: {
        ...valid.recoveryEnvelope,
        fingerprintSha3_256: encodeBase64Url(randomBytes(32)),
      },
    },
    {
      ...valid,
      recoveryEnvelope: { ...valid.recoveryEnvelope, keySetId: randomUUID() },
    },
    {
      ...valid,
      recoveryEnvelope: { ...valid.recoveryEnvelope, schemaVersion: 2 },
    },
    {
      ...valid,
      recoveryEnvelope: {
        ...valid.recoveryEnvelope,
        nonce: encodeBase64Url(randomBytes(11)),
      },
    },
    {
      ...valid,
      recoveryEnvelope: {
        ...valid.recoveryEnvelope,
        ciphertextAndTag: encodeBase64Url(randomBytes(15)),
      },
    },
    {
      ...valid,
      recoveryEnvelope: {
        ...valid.recoveryEnvelope,
        ciphertextAndTag: encodeBase64Url(randomBytes(12_289)),
      },
    },
    { ...valid, recoveryEnvelope: { ...valid.recoveryEnvelope, extra: true } },
  ];
  for (const body of variants) {
    const response = await post(app, cookie, body);
    assert.equal(response.status, 400, JSON.stringify(response.body));
    assert.equal(response.body.error.code, "INVALID_REQUEST");
  }
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const original = valid.fingerprintSha3_256;
  const last = alphabet.indexOf(original.at(-1)!);
  const alternate =
    original.slice(0, -1) + alphabet[(last & 0b111100) | ((last + 1) & 0b11)];
  assert.deepEqual(
    Buffer.from(alternate, "base64url"),
    Buffer.from(original, "base64url"),
  );
  assert.equal(
    (await post(app, cookie, { ...valid, fingerprintSha3_256: alternate }))
      .status,
    400,
  );
  const malformed = await supertest(app)
    .post("/vault/keyset")
    .set("Origin", origin)
    .set("Cookie", cookie)
    .set("Content-Type", "application/json")
    .send("{bad");
  assert.equal(malformed.status, 400);
  const wrongType = await supertest(app)
    .post("/vault/keyset")
    .set("Origin", origin)
    .set("Cookie", cookie)
    .set("Content-Type", "text/plain")
    .send("not JSON");
  assert.equal(wrongType.status, 415);
  const oversized = await post(app, cookie, {
    ...valid,
    extra: "x".repeat(33_000),
  });
  assert.equal(oversized.status, 413);
  assert.equal((await pool.query("SELECT * FROM vault_keysets")).rowCount, 0);
});

test("duplicate and concurrent registration never overwrite the first key set", async () => {
  const app = setup();
  const cookie = await session(app);
  const first = payload();
  const second = payload();
  const results = await Promise.all([
    post(app, cookie, first),
    post(app, cookie, second),
  ]);
  assert.deepEqual(results.map((result) => result.status).sort(), [201, 409]);
  assert.equal((await post(app, cookie, payload())).status, 409);
  const stored = await pool.query<{ key_set_id: string }>(
    "SELECT key_set_id FROM vault_keysets",
  );
  assert.equal(stored.rowCount, 1);
  assert.ok(
    stored.rows[0]!.key_set_id === first.keySetId ||
      stored.rows[0]!.key_set_id === second.keySetId,
  );
});

test("a key-set ID conflict across users rolls back and users retrieve only their own set", async () => {
  const app = setup();
  const firstCookie = await session(app);
  const first = payload();
  assert.equal((await post(app, firstCookie, first)).status, 201);
  const secondCookie = await session(app, "second@example.com");
  const conflicting = { ...payload(), keySetId: first.keySetId };
  conflicting.recoveryEnvelope.keySetId = first.keySetId;
  assert.equal((await post(app, secondCookie, conflicting)).status, 409);
  const states = await pool.query<{ email_normalized: string; state: string }>(
    "SELECT email_normalized, state FROM users ORDER BY email_normalized",
  );
  assert.deepEqual(
    Object.fromEntries(
      states.rows.map((row) => [row.email_normalized, row.state]),
    ),
    {
      "vault@example.com": "key-setup-complete",
      "second@example.com": "registered",
    },
  );
  assert.equal((await pool.query("SELECT * FROM vault_keysets")).rowCount, 1);

  const second = payload();
  assert.equal((await post(app, secondCookie, second)).status, 201);
  const retrieved = await supertest(app)
    .get("/vault/keyset")
    .set("Cookie", secondCookie);
  assert.equal(retrieved.status, 200);
  assert.equal(retrieved.body.keySetId, second.keySetId);
  assert.notEqual(retrieved.body.keySetId, first.keySetId);
});

test("failed state update rolls back an inserted key set", async () => {
  const app = setup();
  const cookie = await session(app);
  await pool.query(`CREATE FUNCTION fail_key_setup_update() RETURNS trigger AS $$
    BEGIN RAISE EXCEPTION 'test failure'; END; $$ LANGUAGE plpgsql`);
  await pool.query(`CREATE TRIGGER fail_key_setup_update
    BEFORE UPDATE OF state ON users FOR EACH ROW EXECUTE FUNCTION fail_key_setup_update()`);
  try {
    const response = await post(app, cookie, payload());
    assert.equal(response.status, 500);
    assert.equal(response.body.error.code, "INTERNAL_ERROR");
    assert.equal((await pool.query("SELECT * FROM vault_keysets")).rowCount, 0);
    const account = await pool.query<{ state: string }>(
      "SELECT state FROM users",
    );
    assert.equal(account.rows[0]?.state, "registered");
  } finally {
    await pool.query("DROP TRIGGER fail_key_setup_update ON users");
    await pool.query("DROP FUNCTION fail_key_setup_update()");
  }
});

test("historical complete account without a row is handled explicitly", async () => {
  const app = setup();
  const cookie = await session(app);
  await pool.query("UPDATE users SET state = 'key-setup-complete'");
  const get = await supertest(app).get("/vault/keyset").set("Cookie", cookie);
  assert.equal(get.status, 409);
  assert.equal(get.body.error.code, "KEYSET_UNAVAILABLE");
  assert.equal((await post(app, cookie, payload())).status, 409);
  assert.equal((await pool.query("SELECT * FROM vault_keysets")).rowCount, 0);
  const account = await pool.query<{ state: string }>(
    "SELECT state FROM users",
  );
  assert.equal(account.rows[0]?.state, "key-setup-complete");
});
