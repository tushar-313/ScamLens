import express from "express";
import type { AppConfig } from "./config/env.js";
import type { AuthRepository } from "./auth/repository.js";
import type { AuthService } from "./auth/service.js";
import { errorHandler, sendError } from "./middleware/errors.js";
import { createAuthRouter } from "./routes/auth.js";
import { createVaultKeySetRouter } from "./routes/vault-keyset.js";
import { createVaultRecordRouter } from "./routes/vault-records.js";
import type { VaultKeySetRepository } from "./vault/keyset-repository.js";
import type { VaultRecordRepository } from "./vault/record-repository.js";

export function createApp(
  config: AppConfig,
  repository: AuthRepository,
  service: AuthService,
  keySetRepository: VaultKeySetRepository,
  recordRepository: VaultRecordRepository,
) {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.TRUST_PROXY_HOPS);
  app.use((request, response, next) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Referrer-Policy", "no-referrer");
    if (request.path.startsWith("/auth") || request.path.startsWith("/vault"))
      response.setHeader("Cache-Control", "no-store");
    const origin = request.get("Origin");
    if (origin && origin !== config.FRONTEND_ORIGIN) {
      sendError(response, 403, "ORIGIN_DENIED", "Origin not allowed");
      return;
    }
    if (origin) {
      response.setHeader("Access-Control-Allow-Origin", origin);
      response.setHeader("Access-Control-Allow-Credentials", "true");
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
  app.use(express.json({ limit: "8kb", strict: true }));
  app.get("/health", (_request, response) =>
    response.json({ status: "ok", service: "backend" }),
  );
  app.use("/auth", createAuthRouter(config, repository, service));
  app.use(errorHandler);
  return app;
}
