import express, { Router, type RequestHandler } from "express";
import { z } from "zod";
import type { AppConfig } from "../config/env.js";
import type { AuthRepository } from "../auth/repository.js";
import {
  activeSession,
  cookieName,
  requireKeySetupComplete,
  requireSession,
} from "../middleware/authorization.js";
import { HttpError } from "../middleware/errors.js";
import { encodeBase64Url } from "../vault/keyset-format.js";
import type { StoredKeySet } from "../vault/keyset-repository.js";
import { VaultKeySetRepository } from "../vault/keyset-repository.js";
import {
  envelopeMatchesAccount,
  InvalidRecordEnvelopeError,
  parseRecordEnvelope,
  parseRecordId,
  parseStoredRecordEnvelope,
  verifyRecordSignature,
} from "../vault/record-format.js";
import {
  RecordConflictError,
  VaultRecordRepository,
} from "../vault/record-repository.js";

const envelopeBody = z.strictObject({
  envelope: z.string().min(1).max(32_768),
});
const updateBody = envelopeBody
  .extend({
    expectedRevision: z
      .number()
      .int()
      .min(1)
      .max(Number.MAX_SAFE_INTEGER - 1),
  })
  .strict();
const deleteBody = z.strictObject({
  expectedRevision: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
});

function parseBody<T>(schema: z.ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body);
  if (!result.success)
    throw new HttpError(400, "INVALID_REQUEST", "Invalid request body");
  return result.data;
}

const jsonOnly: RequestHandler = (request, _response, next) => {
  if (!request.is("application/json")) {
    next(new HttpError(415, "JSON_REQUIRED", "JSON content type required"));
    return;
  }
  next();
};

function asyncRoute(
  handler: (
    request: Parameters<RequestHandler>[0],
    response: Parameters<RequestHandler>[1],
  ) => Promise<void>,
): RequestHandler {
  return (request, response, next) => {
    void handler(request, response).catch(next);
  };
}

function ownerId(response: Parameters<RequestHandler>[1]): string {
  const session = activeSession(response);
  if (!session)
    throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
  return session.userId;
}

function registeredKeys(response: Parameters<RequestHandler>[1]): StoredKeySet {
  const keySet = response.locals.keySet as StoredKeySet | undefined;
  if (!keySet)
    throw new HttpError(
      409,
      "KEYSET_UNAVAILABLE",
      "Account key set unavailable",
    );
  return keySet;
}

function parsePathId(value: string | undefined): string {
  const id = value && parseRecordId(value);
  if (!id) throw new HttpError(400, "INVALID_RECORD_ID", "Invalid record ID");
  return id;
}

function validatedEnvelope(
  encoded: string,
  userId: string,
  keySet: StoredKeySet,
) {
  try {
    const envelope = parseRecordEnvelope(encoded);
    if (
      !envelopeMatchesAccount(
        envelope,
        userId,
        keySet.keySetId,
        keySet.fingerprint,
      )
    )
      throw new InvalidRecordEnvelopeError();
    if (!verifyRecordSignature(envelope, keySet.dsaPublicKey))
      throw new InvalidRecordEnvelopeError();
    return envelope;
  } catch {
    throw new HttpError(400, "INVALID_ENVELOPE", "Invalid record envelope");
  }
}

function metadata(record: {
  recordId: string;
  revision: number;
  createdAt: Date;
  updatedAt: Date;
}) {
  return {
    recordId: record.recordId,
    revision: record.revision,
    createdAt: record.createdAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
  };
}

export function createVaultRecordRouter(
  config: AppConfig,
  authRepository: AuthRepository,
  keySetRepository: VaultKeySetRepository,
  records: VaultRecordRepository,
): Router {
  const router = Router();
  router.use("/records", (_request, response, next) => {
    response.setHeader("Cache-Control", "no-store");
    next();
  });
  router.use(
    "/records",
    requireSession(
      authRepository,
      cookieName(config.NODE_ENV === "production"),
    ),
  );
  router.use("/records", requireKeySetupComplete);
  router.use("/records", (_request, response, next) => {
    void keySetRepository
      .findKeySetByUserId(ownerId(response))
      .then((keySet) => {
        if (!keySet)
          throw new HttpError(
            409,
            "KEYSET_UNAVAILABLE",
            "Account key set unavailable",
          );
        response.locals.keySet = keySet;
        next();
      })
      .catch(next);
  });

  router.post(
    "/records",
    jsonOnly,
    express.json({ limit: "40kb", strict: true }),
    asyncRoute(async (request, response) => {
      const { envelope: encoded } = parseBody(envelopeBody, request.body);
      const envelope = validatedEnvelope(
        encoded,
        ownerId(response),
        registeredKeys(response),
      );
      if (envelope.revision !== 1)
        throw new HttpError(
          400,
          "INVALID_REVISION",
          "Initial revision must be 1",
        );
      try {
        await records.create(
          ownerId(response),
          envelope.recordId,
          envelope.bytes,
        );
      } catch (error) {
        if (error instanceof RecordConflictError)
          throw new HttpError(409, "RECORD_CONFLICT", "Record already exists");
        throw error;
      }
      response.status(201).json({ recordId: envelope.recordId, revision: 1 });
    }),
  );

  router.get(
    "/records",
    asyncRoute(async (_request, response) => {
      const rows = await records.list(ownerId(response));
      response.json({ records: rows.map(metadata) });
    }),
  );

  router.get(
    "/records/:recordId",
    asyncRoute(async (request, response) => {
      const record = await records.find(
        ownerId(response),
        parsePathId(request.params.recordId),
      );
      if (!record) throw new HttpError(404, "NOT_FOUND", "Record not found");
      try {
        const envelope = parseStoredRecordEnvelope(record.envelope);
        const keySet = registeredKeys(response);
        if (
          !envelopeMatchesAccount(
            envelope,
            ownerId(response),
            keySet.keySetId,
            keySet.fingerprint,
          ) ||
          envelope.recordId !== record.recordId ||
          envelope.revision !== record.revision ||
          !verifyRecordSignature(envelope, keySet.dsaPublicKey)
        )
          throw new InvalidRecordEnvelopeError();
      } catch {
        throw new HttpError(
          409,
          "RECORD_UNAVAILABLE",
          "Record envelope unavailable",
        );
      }
      response.json({
        ...metadata(record),
        envelope: encodeBase64Url(record.envelope),
      });
    }),
  );

  router.put(
    "/records/:recordId",
    jsonOnly,
    express.json({ limit: "40kb", strict: true }),
    asyncRoute(async (request, response) => {
      const recordId = parsePathId(request.params.recordId);
      const body = parseBody(updateBody, request.body);
      const envelope = validatedEnvelope(
        body.envelope,
        ownerId(response),
        registeredKeys(response),
      );
      if (
        envelope.recordId !== recordId ||
        envelope.revision !== body.expectedRevision + 1
      )
        throw new HttpError(
          400,
          "INVALID_REVISION",
          "Invalid record revision or ID",
        );
      const result = await records.update(
        ownerId(response),
        recordId,
        body.expectedRevision,
        envelope.revision,
        envelope.bytes,
      );
      if (result === "missing")
        throw new HttpError(404, "NOT_FOUND", "Record not found");
      if (result === "conflict")
        throw new HttpError(
          409,
          "REVISION_CONFLICT",
          "Record revision conflict",
        );
      response.json({ recordId, revision: envelope.revision });
    }),
  );

  router.delete(
    "/records/:recordId",
    jsonOnly,
    express.json({ limit: "8kb", strict: true }),
    asyncRoute(async (request, response) => {
      const recordId = parsePathId(request.params.recordId);
      const { expectedRevision } = parseBody(deleteBody, request.body);
      const result = await records.delete(
        ownerId(response),
        recordId,
        expectedRevision,
      );
      if (result === "missing")
        throw new HttpError(404, "NOT_FOUND", "Record not found");
      if (result === "conflict")
        throw new HttpError(
          409,
          "REVISION_CONFLICT",
          "Record revision conflict",
        );
      response.status(204).end();
    }),
  );
  return router;
}
