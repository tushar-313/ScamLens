import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, before, beforeEach, test } from "node:test";
import { Pool } from "pg";
import supertest from "supertest";
import { encodeCBOR } from "@levischuck/tiny-cbor";
import { createApp } from "../src/app.js";
import { AuthRepository } from "../src/auth/repository.js";
import { AuthService } from "../src/auth/service.js";
import { readConfig } from "../src/config/env.js";
import { runMigrations } from "../src/db/migrations.js";
import {
  bytesToUuid,
  encodeBase64Url,
  uuidToBytes,
} from "../src/vault/keyset-format.js";
import { VaultKeySetRepository } from "../src/vault/keyset-repository.js";
import { VaultRecordRepository } from "../src/vault/record-repository.js";

const databaseUrl = process.env.TEST_DATABASE_URL;
if (!databaseUrl || !new URL(databaseUrl).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a disposable *_test database");
const schemaName = `records_test_${randomUUID().replaceAll("-", "")}`;
const adminPool = new Pool({ connectionString: databaseUrl });
const pool = new Pool({
  connectionString: databaseUrl,
  options: `-c search_path=${schemaName}`,
});
const origin = "http://127.0.0.1:5173";
const password = "disposable-record-test-password";

// Runtime imports exercise the actual browser crypto implementation; only test
// data is generated. The backend production code never imports frontend code.
const foundation = await import(
  new URL("../../frontend/src/lib/crypto/foundation.ts", import.meta.url).href
);
const format = await import(
  new URL("../../frontend/src/lib/crypto/format.ts", import.meta.url).href
);
type Bundle = ReturnType<typeof foundation.generateKeyBundle>;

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

async function login(app: ReturnType<typeof createApp>, email: string) {
  await supertest(app)
    .post("/auth/register")
    .set("Origin", origin)
    .send({ email, password });
  const result = await supertest(app)
    .post("/auth/login")
    .set("Origin", origin)
    .send({ email, password });
  assert.equal(result.status, 200);
  return {
    cookie: (result.headers["set-cookie"]?.[0] as string).split(";")[0]!,
    userId: result.body.userId as string,
  };
}

async function registerKeys(
  app: ReturnType<typeof createApp>,
  cookie: string,
  userId: string,
) {
  const bundle = foundation.generateKeyBundle() as Bundle;
  const keySetId = randomUUID();
  const entropy = randomBytes(32);
  const wrapped = await foundation.wrapKeyBundle(
    uuidToBytes(userId),
    uuidToBytes(keySetId),
    entropy,
    bundle,
  );
  entropy.fill(0);
  const fingerprint = encodeBase64Url(wrapped.fingerprint);
  const response = await supertest(app)
    .post("/vault/keyset")
    .set("Origin", origin)
    .set("Cookie", cookie)
    .send({
      schemaVersion: 1,
      keySetId,
      kemPublicKey: encodeBase64Url(bundle.kemPublicKey),
      dsaPublicKey: encodeBase64Url(bundle.dsaPublicKey),
      fingerprintSha3_256: fingerprint,
      recoveryEnvelope: {
        schemaVersion: 1,
        keySetId,
        fingerprintSha3_256: fingerprint,
        salt: encodeBase64Url(wrapped.salt),
        nonce: encodeBase64Url(wrapped.nonce),
        ciphertextAndTag: encodeBase64Url(wrapped.ciphertextAndTag),
      },
    });
  assert.equal(response.status, 201);
  return { bundle, keySetId, fingerprint: wrapped.fingerprint };
}

async function envelope(
  userId: string,
  recordId: string,
  keySetId: string,
  fingerprint: Uint8Array,
  bundle: Bundle,
  revision: number,
  overrides: Partial<{
    userId: string;
    recordId: string;
    keySetId: string;
    fingerprint: Uint8Array;
  }> = {},
) {
  const sealed = await foundation.sealRecord(
    {
      userId: uuidToBytes(overrides.userId ?? userId),
      recordId: uuidToBytes(overrides.recordId ?? recordId),
      revision,
      keySetId: uuidToBytes(overrides.keySetId ?? keySetId),
      fingerprint: overrides.fingerprint ?? fingerprint,
    },
    new TextEncoder().encode(`disposable secret ${revision}`),
    bundle,
  );
  return { sealed, encoded: encodeBase64Url(format.encodeEnvelope(sealed)) };
}

function send(
  app: ReturnType<typeof createApp>,
  method: "post" | "put" | "delete",
  path: string,
  cookie: string,
  body: object,
) {
  const agent = supertest(app);
  return agent[method](path)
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

test("browser-generated signed envelope creates, lists, retrieves, updates and deletes", async () => {
  const app = setup();
  const { cookie, userId } = await login(app, "one@example.com");
  const keys = await registerKeys(app, cookie, userId);
  const recordId = randomUUID();
  const first = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
  );
  const created = await send(app, "post", "/vault/records", cookie, {
    envelope: first.encoded,
  });
  assert.equal(created.status, 201);
  assert.equal(created.headers["cache-control"], "no-store");
  assert.deepEqual(created.body, { recordId, revision: 1 });
  const list = await supertest(app).get("/vault/records").set("Cookie", cookie);
  assert.equal(list.status, 200);
  assert.equal(list.body.records.length, 1);
  assert.deepEqual(Object.keys(list.body.records[0]).sort(), [
    "createdAt",
    "recordId",
    "revision",
    "updatedAt",
  ]);
  const fetched = await supertest(app)
    .get(`/vault/records/${recordId}`)
    .set("Cookie", cookie);
  assert.equal(fetched.status, 200);
  assert.equal(fetched.body.envelope, first.encoded);
  const second = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    2,
  );
  const updated = await send(app, "put", `/vault/records/${recordId}`, cookie, {
    envelope: second.encoded,
    expectedRevision: 1,
  });
  assert.equal(updated.status, 200);
  assert.deepEqual(updated.body, { recordId, revision: 2 });
  assert.equal(
    (
      await supertest(app)
        .get(`/vault/records/${recordId}`)
        .set("Cookie", cookie)
    ).body.envelope,
    second.encoded,
  );
  assert.equal(
    (
      await send(app, "put", `/vault/records/${recordId}`, cookie, {
        envelope: second.encoded,
        expectedRevision: 1,
      })
    ).status,
    409,
  );
  assert.equal(
    (
      await send(app, "delete", `/vault/records/${recordId}`, cookie, {
        expectedRevision: 1,
      })
    ).status,
    409,
  );
  assert.equal(
    (
      await send(app, "delete", `/vault/records/${recordId}`, cookie, {
        expectedRevision: 2,
      })
    ).status,
    204,
  );
  assert.equal(
    (
      await supertest(app)
        .get(`/vault/records/${recordId}`)
        .set("Cookie", cookie)
    ).status,
    404,
  );
});

test("every route rejects missing key set and unauthenticated or incomplete sessions", async () => {
  const app = setup();
  const recordId = randomUUID();
  assert.equal((await supertest(app).get("/vault/records")).status, 401);
  const { cookie } = await login(app, "one@example.com");
  assert.equal(
    (await supertest(app).get("/vault/records").set("Cookie", cookie)).status,
    403,
  );
  await pool.query("UPDATE users SET state = 'key-setup-complete'");
  for (const request of [
    supertest(app).get("/vault/records").set("Cookie", cookie),
    supertest(app).get(`/vault/records/${recordId}`).set("Cookie", cookie),
    send(app, "post", "/vault/records", cookie, {}),
    send(app, "put", `/vault/records/${recordId}`, cookie, {}),
    send(app, "delete", `/vault/records/${recordId}`, cookie, {}),
  ]) {
    const response = await request;
    assert.equal(response.status, 409);
    assert.equal(response.body.error.code, "KEYSET_UNAVAILABLE");
  }
});

test("other users cannot retrieve, update or delete a known record ID", async () => {
  const app = setup();
  const owner = await login(app, "one@example.com");
  const ownerKeys = await registerKeys(app, owner.cookie, owner.userId);
  const recordId = randomUUID();
  const first = await envelope(
    owner.userId,
    recordId,
    ownerKeys.keySetId,
    ownerKeys.fingerprint,
    ownerKeys.bundle,
    1,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", owner.cookie, {
        envelope: first.encoded,
      })
    ).status,
    201,
  );
  const other = await login(app, "two@example.com");
  const otherKeys = await registerKeys(app, other.cookie, other.userId);
  const otherEnvelope = await envelope(
    other.userId,
    recordId,
    otherKeys.keySetId,
    otherKeys.fingerprint,
    otherKeys.bundle,
    2,
  );
  assert.deepEqual(
    (await supertest(app).get("/vault/records").set("Cookie", other.cookie))
      .body.records,
    [],
  );
  assert.equal(
    (
      await supertest(app)
        .get(`/vault/records/${recordId}`)
        .set("Cookie", other.cookie)
    ).status,
    404,
  );
  assert.equal(
    (
      await send(app, "put", `/vault/records/${recordId}`, other.cookie, {
        envelope: otherEnvelope.encoded,
        expectedRevision: 1,
      })
    ).status,
    404,
  );
  assert.equal(
    (
      await send(app, "delete", `/vault/records/${recordId}`, other.cookie, {
        expectedRevision: 1,
      })
    ).status,
    404,
  );
  assert.equal(
    (
      await supertest(app)
        .get(`/vault/records/${recordId}`)
        .set("Cookie", owner.cookie)
    ).status,
    200,
  );
});

test("tampered and mismatched envelopes are rejected without insertion", async () => {
  const app = setup();
  const { cookie, userId } = await login(app, "one@example.com");
  const keys = await registerKeys(app, cookie, userId);
  const recordId = randomUUID();
  const first = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
  );
  const original = Buffer.from(first.encoded, "base64url");
  const alteredCiphertext = Buffer.from(original);
  const where = alteredCiphertext.indexOf(first.sealed.ciphertextAndTag);
  assert.ok(where > 0);
  alteredCiphertext[where] = alteredCiphertext[where]! ^ 1;
  const alteredHeader = Buffer.from(original);
  const userOffset = alteredHeader.indexOf(uuidToBytes(userId));
  assert.ok(userOffset > 0);
  alteredHeader[userOffset] = alteredHeader[userOffset]! ^ 1;
  const alteredSignature = Buffer.from(original);
  alteredSignature[alteredSignature.length - 1] =
    alteredSignature[alteredSignature.length - 1]! ^ 1;
  const noncanonical = Buffer.concat([
    Buffer.from([0x98, 0x02]),
    original.subarray(1),
  ]);
  const wrongUser = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
    { userId: randomUUID() },
  );
  const wrongSet = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
    { keySetId: randomUUID() },
  );
  const changedCore = {
    ...first.sealed,
    header: { ...first.sealed.header, fingerprint: randomBytes(32) },
  };
  const wrongFingerprint = format.encodeEnvelope({
    ...changedCore,
    signature: foundation.signRecord(changedCore, keys.bundle.dsaSecretKey),
  });
  const header = first.sealed.header;
  const rawHeader = [
    1,
    header.userId,
    header.recordId,
    1,
    header.keySetId,
    header.fingerprint,
  ];
  const rawCore = [
    rawHeader,
    first.sealed.kemCiphertext,
    first.sealed.kdfSalt,
    first.sealed.nonce,
    first.sealed.ciphertextAndTag,
  ];
  const wrongVersion = encodeCBOR([
    [[2, ...rawHeader.slice(1)], ...rawCore.slice(1)],
    first.sealed.signature,
  ]);
  const extraField = encodeCBOR([rawCore, first.sealed.signature, 7]);
  const oversizedCiphertext = encodeCBOR([
    [
      rawHeader,
      first.sealed.kemCiphertext,
      first.sealed.kdfSalt,
      first.sealed.nonce,
      randomBytes(16_401),
    ],
    first.sealed.signature,
  ]);
  const bad = [
    alteredCiphertext,
    alteredHeader,
    alteredSignature,
    noncanonical,
  ].map(encodeBase64Url);
  bad.push(
    wrongUser.encoded,
    wrongSet.encoded,
    encodeBase64Url(wrongFingerprint),
    encodeBase64Url(wrongVersion),
    encodeBase64Url(extraField),
    encodeBase64Url(oversizedCiphertext),
  );
  for (const encoded of bad) {
    const response = await send(app, "post", "/vault/records", cookie, {
      envelope: encoded,
    });
    assert.equal(response.status, 400, JSON.stringify(response.body));
  }
  assert.equal((await pool.query("SELECT 1 FROM vault_records")).rowCount, 0);
});

test("retrieval refuses a stored envelope whose signature was changed in the database", async () => {
  const app = setup();
  const { cookie, userId } = await login(app, "one@example.com");
  const keys = await registerKeys(app, cookie, userId);
  const recordId = randomUUID();
  const first = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: first.encoded,
      })
    ).status,
    201,
  );
  const altered = Buffer.from(first.encoded, "base64url");
  altered[altered.length - 1] = altered[altered.length - 1]! ^ 1;
  await pool.query(
    "UPDATE vault_records SET envelope = $1 WHERE record_id = $2",
    [altered, recordId],
  );
  const retrieved = await supertest(app)
    .get(`/vault/records/${recordId}`)
    .set("Cookie", cookie);
  assert.equal(retrieved.status, 409);
  assert.equal(retrieved.body.error.code, "RECORD_UNAVAILABLE");
});

test("duplicate IDs, invalid revisions, stale concurrency, malformed input and body limits", async () => {
  const app = setup();
  const { cookie, userId } = await login(app, "one@example.com");
  const keys = await registerKeys(app, cookie, userId);
  const recordId = randomUUID();
  const first = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    1,
  );
  const second = await envelope(
    userId,
    recordId,
    keys.keySetId,
    keys.fingerprint,
    keys.bundle,
    2,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: second.encoded,
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: first.encoded,
      })
    ).status,
    201,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: first.encoded,
      })
    ).status,
    409,
  );
  const attempts = await Promise.all(
    [1, 2].map(() =>
      send(app, "put", `/vault/records/${recordId}`, cookie, {
        envelope: second.encoded,
        expectedRevision: 1,
      }),
    ),
  );
  assert.deepEqual(attempts.map((item) => item.status).sort(), [200, 409]);
  assert.equal(
    (
      await send(app, "put", `/vault/records/${recordId}`, cookie, {
        envelope: second.encoded,
        expectedRevision: 1,
        userId,
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: first.encoded,
        extra: true,
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await supertest(app)
        .get("/vault/records/not-a-uuid")
        .set("Cookie", cookie)
    ).status,
    400,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: "x".repeat(41_000),
      })
    ).status,
    413,
  );
  assert.equal(
    (
      await send(app, "post", "/vault/records", cookie, {
        envelope: encodeBase64Url(randomBytes(24_577)),
      })
    ).status,
    400,
  );
  const malformed = await supertest(app)
    .post("/vault/records")
    .set("Origin", origin)
    .set("Cookie", cookie)
    .set("Content-Type", "application/json")
    .send("{bad");
  assert.equal(malformed.status, 400);
  const invalidB64 = await send(app, "post", "/vault/records", cookie, {
    envelope: first.encoded + "=",
  });
  assert.equal(invalidB64.status, 400);
  assert.equal(bytesToUuid(uuidToBytes(recordId)), recordId);
});

test("migration 004 enforces owner, revision and envelope-size constraints", async () => {
  const app = setup();
  const { userId } = await login(app, "one@example.com");
  const insert = (owner: string, revision: number, bytes: Buffer) =>
    pool.query(
      "INSERT INTO vault_records (user_id, record_id, revision, envelope) VALUES ($1, $2, $3, $4)",
      [owner, randomUUID(), revision, bytes],
    );
  await assert.rejects(insert(randomUUID(), 1, Buffer.from([1])));
  await assert.rejects(insert(userId, 0, Buffer.from([1])));
  await assert.rejects(insert(userId, 1, Buffer.alloc(0)));
  await assert.rejects(insert(userId, 1, Buffer.alloc(24_577)));
  assert.equal((await pool.query("SELECT 1 FROM vault_records")).rowCount, 0);
});
