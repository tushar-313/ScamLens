import express, { Router, type RequestHandler } from "express";
import type { AppConfig } from "../config/env.js";
import type { AuthRepository } from "../auth/repository.js";
import {
  activeSession,
  cookieName,
  requireKeySetupComplete,
  requireSession,
} from "../middleware/authorization.js";
import { HttpError } from "../middleware/errors.js";
import {
  encodeBase64Url,
  validateKeySetRequest,
} from "../vault/keyset-format.js";
import {
  KeySetConflictError,
  type StoredKeySet,
  VaultKeySetRepository,
} from "../vault/keyset-repository.js";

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

function keySetResponse(keySet: StoredKeySet) {
  const fingerprint = encodeBase64Url(keySet.fingerprint);
  return {
    schemaVersion: keySet.schemaVersion,
    keySetId: keySet.keySetId,
    kemPublicKey: encodeBase64Url(keySet.kemPublicKey),
    dsaPublicKey: encodeBase64Url(keySet.dsaPublicKey),
    fingerprintSha3_256: fingerprint,
    recoveryEnvelope: {
      schemaVersion: keySet.schemaVersion,
      keySetId: keySet.keySetId,
      fingerprintSha3_256: fingerprint,
      salt: encodeBase64Url(keySet.recoverySalt),
      nonce: encodeBase64Url(keySet.recoveryNonce),
      ciphertextAndTag: encodeBase64Url(keySet.recoveryCiphertext),
    },
    createdAt: keySet.createdAt.toISOString(),
  };
}

export function createVaultKeySetRouter(
  config: AppConfig,
  authRepository: AuthRepository,
  keySetRepository: VaultKeySetRepository,
): Router {
  const router = Router();
  const authenticated = requireSession(
    authRepository,
    cookieName(config.NODE_ENV === "production"),
  );
  router.use("/keyset", (_request, response, next) => {
    response.setHeader("Cache-Control", "no-store");
    next();
  });

  router.post(
    "/keyset",
    authenticated,
    jsonOnly,
    express.json({ limit: "32kb", strict: true }),
    asyncRoute(async (request, response) => {
      const keySet = validateKeySetRequest(request.body);
      if (!keySet)
        throw new HttpError(400, "INVALID_REQUEST", "Invalid request body");
      const session = activeSession(response);
      if (!session)
        throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
      try {
        await keySetRepository.registerInitialKeySet(session.userId, keySet);
      } catch (error) {
        if (error instanceof KeySetConflictError)
          throw new HttpError(
            409,
            "KEY_SETUP_CONFLICT",
            "Key setup unavailable",
          );
        throw error;
      }
      response.status(201).json({
        keySetId: keySet.keySetId,
        fingerprintSha3_256: encodeBase64Url(keySet.fingerprint),
        state: "key-setup-complete",
      });
    }),
  );

  router.get(
    "/keyset",
    authenticated,
    requireKeySetupComplete,
    asyncRoute(async (_request, response) => {
      const session = activeSession(response);
      if (!session)
        throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
      const keySet = await keySetRepository.findKeySetByUserId(session.userId);
      if (!keySet)
        throw new HttpError(
          409,
          "KEYSET_UNAVAILABLE",
          "Account key set unavailable",
        );
      response.json(keySetResponse(keySet));
    }),
  );

  return router;
}
