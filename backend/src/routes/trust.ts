import express, { Router, type RequestHandler } from "express";
import { rateLimit } from "express-rate-limit";
import { z } from "zod";
import type { AppConfig } from "../config/env.js";
import { HttpError } from "../middleware/errors.js";
import {
  CommunityTrustStore,
  type CommunityArchetype,
} from "../trust/community-store.js";
import {
  callAnalyzeEngine,
  FALLBACK_SAMPLES,
  fetchEngineHealth,
} from "../trust/engine-client.js";
import { extractMediaSignal } from "../trust/media-signals.js";
import { analyzeUrlSignals, collectUrls } from "../trust/url-signals.js";

const archetypeEnum = z.enum([
  "phishing_impersonation",
  "investment_crypto",
  "fake_ecommerce",
  "job_task_scam",
  "ato_bec",
]);

const analyzeSchema = z.strictObject({
  text: z.string().max(20_000).default(""),
  url: z
    .string()
    .trim()
    .max(2_048)
    .refine((raw) => {
      if (!raw) return true;
      if (
        /^[a-z][a-z0-9+.-]*:/i.test(raw) &&
        !/^(https?:\/\/|upi:\/\/pay\?)/i.test(raw)
      )
        return false;
      try {
        const parsed = new URL(
          /^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`,
        );
        return Boolean(parsed.hostname) && !/\s/.test(raw);
      } catch {
        return false;
      }
    })
    .optional(),
  context: z.string().max(1_000).optional(),
  source_channel: z.enum(["web", "sms", "qr", "extension", "email"]).optional(),
  media: z
    .strictObject({
      base64_data: z.string().min(1).max(7_200_000),
      mime_type: z.string().max(120).optional(),
      file_name: z.string().max(160).optional(),
    })
    .optional(),
});

const communityLookupSchema = z.strictObject({
  indicator: z.string().min(1).max(2_048),
});

const communityReportSchema = z.strictObject({
  indicator: z.string().min(1).max(2_048),
  category: archetypeEnum,
  note: z.string().max(200).optional(),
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
  communityStore?: CommunityTrustStore;
}

export function createTrustRouter(
  config: AppConfig,
  options: TrustRouterOptions,
): Router {
  const router = Router();
  const fetchImpl = options.fetchImpl ?? fetch;
  const community = options.communityStore ?? new CommunityTrustStore();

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

  const reportLimiter = rateLimit({
    windowMs: 60_000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: {
        code: "RATE_LIMITED",
        message: "Too many community reports submitted. Try again shortly.",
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

  router.get("/community", (_request, response) => {
    response.json(community.summary());
  });

  router.post(
    "/community/lookup",
    jsonOnly,
    express.json({ limit: "8kb", strict: true }),
    (request, response, next) => {
      const parsed = communityLookupSchema.safeParse(request.body);
      if (!parsed.success) {
        next(new HttpError(400, "INVALID_REQUEST", "Invalid lookup request"));
        return;
      }
      response.json(community.lookup(parsed.data.indicator));
    },
  );

  router.post(
    "/community/report",
    reportLimiter,
    jsonOnly,
    express.json({ limit: "8kb", strict: true }),
    (request, response, next) => {
      const parsed = communityReportSchema.safeParse(request.body);
      if (!parsed.success) {
        next(new HttpError(400, "INVALID_REQUEST", "Invalid report payload"));
        return;
      }
      try {
        const record = community.report({
          indicator: parsed.data.indicator,
          category: parsed.data.category as CommunityArchetype,
          note: parsed.data.note,
        });
        response.status(201).json({ record });
      } catch {
        next(new HttpError(400, "INVALID_INDICATOR", "Invalid indicator"));
      }
    },
  );

  router.post(
    "/analyze",
    analyzeLimiter,
    jsonOnly,
    express.json({ limit: "7mb", strict: true }),
    (request, response, next) => {
      const parsed = analyzeSchema.safeParse(request.body);
      if (!parsed.success) {
        const badUrl = parsed.error.issues.some((i) => i.path[0] === "url");
        next(
          new HttpError(
            400,
            badUrl ? "INVALID_URL" : "INVALID_REQUEST",
            badUrl
              ? "Enter a valid http(s):// URL or upi://pay link without spaces."
              : "Invalid scan payload",
          ),
        );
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
        const urls = collectUrls(input.text, input.url).filter(
          (u) => !u.toLowerCase().startsWith("upi://"),
        );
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
            source_channel: input.source_channel,
            url_signals: urlSignals,
            media_signal: mediaSignal,
            media: input.media,
          },
          fetchImpl,
        );

        // Gather URL + UPI indicators for privacy-preserving SHA3-256 community lookup
        const indicators: string[] = [...urls];
        if (input.url && input.url.toLowerCase().startsWith("upi://")) {
          indicators.push(input.url);
        }
        const upiMatches = input.text.match(/upi:\/\/pay\?[^\s<>'"]+/gi) ?? [];
        indicators.push(...upiMatches);
        const communityMatches = community.lookupMany(indicators);

        response.json({
          ...result,
          community_matches: communityMatches,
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
