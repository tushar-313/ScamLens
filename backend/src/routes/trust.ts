import express, { Router, type RequestHandler } from "express";
import { rateLimit } from "express-rate-limit";
import { z } from "zod";
import type { AppConfig } from "../config/env.js";
import { HttpError } from "../middleware/errors.js";
import {
  callAnalyzeEngine,
  FALLBACK_SAMPLES,
  fetchEngineHealth,
} from "../trust/engine-client.js";
import { extractMediaSignal } from "../trust/media-signals.js";
import { analyzeUrlSignals, collectUrls } from "../trust/url-signals.js";

const analyzeSchema = z.strictObject({
  text: z.string().max(20_000).default(""),
  url: z.string().max(2_048).optional(),
  context: z.string().max(1_000).optional(),
  media: z
    .strictObject({
      base64_data: z.string().min(1).max(7_200_000),
      mime_type: z.string().max(120).optional(),
      file_name: z.string().max(160).optional(),
    })
    .optional(),
});

const jsonOnly: RequestHandler = (request, _response, next) => {
  if (!request.is("application/json")) {
    next(new HttpError(415, "JSON_REQUIRED", "JSON content type required"));
    return;
  }
  next();
};

export interface TrustRouterOptions {
  databaseConnected: boolean;
  fetchImpl?: typeof fetch;
}

export function createTrustRouter(
  config: AppConfig,
  options: TrustRouterOptions,
): Router {
  const router = Router();
  const fetchImpl = options.fetchImpl ?? fetch;

  const analyzeLimiter = rateLimit({
    windowMs: 60_000,
    limit: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: {
        code: "RATE_LIMITED",
        message: "Too many scan requests. Please wait a moment.",
      },
    },
  });

  router.get("/status", (_request, response, next) => {
    void fetchEngineHealth(config.AI_ENGINE_URL, fetchImpl)
      .then((aiEngine) => {
        response.json({
          status: "ok",
          databaseConnected: options.databaseConnected,
          rdapEnabled: config.ENABLE_RDAP_LOOKUP,
          aiEngine,
        });
      })
      .catch(next);
  });

  router.get("/samples", (_request, response) => {
    response.json({ samples: FALLBACK_SAMPLES });
  });

  router.post(
    "/analyze",
    analyzeLimiter,
    jsonOnly,
    express.json({ limit: "7mb", strict: true }),
    (request, response, next) => {
      const parsed = analyzeSchema.safeParse(request.body);
      if (!parsed.success) {
        next(new HttpError(400, "INVALID_REQUEST", "Invalid scan payload"));
        return;
      }
      const input = parsed.data;
      const hasContent = Boolean(
        input.text.trim() || input.url?.trim() || input.media,
      );
      if (!hasContent) {
        next(
          new HttpError(
            400,
            "EMPTY_REQUEST",
            "Provide text, a URL, or an image to analyze.",
          ),
        );
        return;
      }

      void (async () => {
        const urls = collectUrls(input.text, input.url);
        const urlSignals = await analyzeUrlSignals(urls, {
          enableRdap: config.ENABLE_RDAP_LOOKUP,
          fetchImpl,
        });

        let mediaSignal = undefined;
        if (input.media) {
          const extracted = extractMediaSignal(input.media);
          if (!extracted) {
            throw new HttpError(
              400,
              "INVALID_MEDIA",
              "Image payload could not be decoded or exceeds 5 MB.",
            );
          }
          mediaSignal = extracted.signal;
        }

        const { engineStatus, result } = await callAnalyzeEngine(
          config.AI_ENGINE_URL,
          {
            text: input.text,
            url: input.url,
            context: input.context,
            url_signals: urlSignals,
            media_signal: mediaSignal,
            media: input.media,
          },
          fetchImpl,
        );

        response.json({
          ...result,
          gateway: {
            engineStatus,
            databaseConnected: options.databaseConnected,
            rdapEnabled: config.ENABLE_RDAP_LOOKUP,
            scannedAt: new Date().toISOString(),
          },
        });
      })().catch(next);
    },
  );

  return router;
}
