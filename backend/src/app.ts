import express, { Router } from "express";
import type { AppConfig } from "./config/env.js";
import type { AuthRepository } from "./auth/repository.js";
import type { AuthService } from "./auth/service.js";
import { errorHandler, sendError } from "./middleware/errors.js";
import { createAuthRouter } from "./routes/auth.js";
import { createTrustRouter } from "./routes/trust.js";
import { createVaultKeySetRouter } from "./routes/vault-keyset.js";
import { createVaultRecordRouter } from "./routes/vault-records.js";
import type { VaultKeySetRepository } from "./vault/keyset-repository.js";
import type { VaultRecordRepository } from "./vault/record-repository.js";

function databaseUnavailableRouter(): Router {
  const router = Router();
  router.use((_request, response) => {
    sendError(
      response,
      503,
      "DATABASE_UNAVAILABLE",
      "PostgreSQL is not connected. Trust Assistant scans still work, while accounts and PQC Vault require PostgreSQL.",
    );
  });
  return router;
}

export interface CreateAppOptions {
  fetchImpl?: typeof fetch;
}

export function createApp(
  config: AppConfig,
  repository?: AuthRepository,
  service?: AuthService,
  keySetRepository?: VaultKeySetRepository,
  recordRepository?: VaultRecordRepository,
  options: CreateAppOptions = {},
) {
  const databaseConnected = Boolean(
    repository && service && keySetRepository && recordRepository,
  );
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.TRUST_PROXY_HOPS);
  app.use((request, response, next) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Referrer-Policy", "no-referrer");
    if (
      request.path.startsWith("/auth") ||
      request.path.startsWith("/vault") ||
      request.path.startsWith("/trust")
    )
      response.setHeader("Cache-Control", "no-store");
    const origin = request.get("Origin");
    const isExtensionTrustRequest =
      Boolean(origin?.startsWith("chrome-extension://")) &&
      request.path.startsWith("/trust");
    if (
      origin &&
      origin !== config.FRONTEND_ORIGIN &&
      !isExtensionTrustRequest
    ) {
      sendError(response, 403, "ORIGIN_DENIED", "Origin not allowed");
      return;
    }
    if (origin) {
      response.setHeader("Access-Control-Allow-Origin", origin);
      if (!isExtensionTrustRequest) {
        response.setHeader("Access-Control-Allow-Credentials", "true");
      }
      response.setHeader("Access-Control-Allow-Headers", "Content-Type");
      response.setHeader(
        "Access-Control-Allow-Methods",
        "GET, POST, PUT, DELETE",
      );
      response.setHeader("Vary", "Origin");
    }
    if (request.method === "OPTIONS") {
      response.status(204).end();
      return;
    }
    if (!["GET", "HEAD"].includes(request.method) && !origin) {
      sendError(response, 403, "ORIGIN_REQUIRED", "Origin required");
      return;
    }
    next();
  });

  app.use(
    "/trust",
    createTrustRouter(config, {
      databaseConnected,
      fetchImpl: options.fetchImpl,
    }),
  );

  if (repository && service && keySetRepository && recordRepository) {
    app.use(
      "/vault",
      createVaultKeySetRouter(config, repository, keySetRepository),
    );
    app.use(
      "/vault",
      createVaultRecordRouter(
        config,
        repository,
        keySetRepository,
        recordRepository,
      ),
    );
  } else {
    app.use("/vault", databaseUnavailableRouter());
  }

  app.use(express.json({ limit: "8kb", strict: true }));
  app.get("/health", (_request, response) =>
    response.json({
      status: "ok",
      service: "backend",
      databaseConnected,
    }),
  );

  if (repository && service) {
    app.use("/auth", createAuthRouter(config, repository, service));
  } else {
    app.use("/auth", databaseUnavailableRouter());
  }
  app.use(errorHandler);
  return app;
}
