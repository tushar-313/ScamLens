import type { RequestHandler, Router as ExpressRouter } from "express";
import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import { z } from "zod";
import { AuthService, MailDeliveryError, sessionLifetimeMs } from "../auth/service.js";
import { AuthRepository } from "../auth/repository.js";
import { isCanonicalToken } from "../auth/tokens.js";
import type { AppConfig } from "../config/env.js";
import { activeSession, cookieName, requireSession, sessionCookieToken } from "../middleware/authorization.js";
import { HttpError, sendError } from "../middleware/errors.js";

const email = z.string().trim().toLowerCase().pipe(z.email().max(254));
const registerBody = z.strictObject({ email, password: z.string().min(12).max(128) });
const emailBody = z.strictObject({ email });
const loginBody = z.strictObject({ email, password: z.string().max(128) });
const tokenBody = z.strictObject({ token: z.string().refine(isCanonicalToken) });
const emptyBody = z.strictObject({});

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

function limited(limit: number): RequestHandler {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (_request, response) =>
      sendError(response, 429, "RATE_LIMITED", "Too many requests"),
  });
}

function asyncRoute(
  handler: (request: Parameters<RequestHandler>[0], response: Parameters<RequestHandler>[1]) => Promise<void>,
): RequestHandler {
  return (request, response, next) => {
    void handler(request, response).catch(next);
  };
}

function sessionResponse(
  session: { userId: string; state: string; expiresAt: Date },
): { userId: string; state: string; expiresAt: string } {
  return {
    userId: session.userId,
    state: session.state,
    expiresAt: session.expiresAt.toISOString(),
  };
}

export function createAuthRouter(
  config: AppConfig,
  repository: AuthRepository,
  service: AuthService,
): ExpressRouter {
  const router = Router();
  const name = cookieName(config.NODE_ENV === "production");
  const cookieOptions = {
    httpOnly: true,
    secure: config.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/",
  };
  const authenticated = requireSession(repository, name);

  router.post(
    "/register",
    limited(5),
    jsonOnly,
    asyncRoute(async (request, response) => {
      const { email: address, password } = parseBody(registerBody, request.body);
      try {
        await service.register(address, password);
      } catch (error) {
        if (error instanceof MailDeliveryError)
          throw new HttpError(503, "MAIL_UNAVAILABLE", "Verification email unavailable");
        throw error;
      }
      response.status(202).json({ status: "accepted" });
    }),
  );

  router.post(
    "/verification-resend",
    limited(3),
    jsonOnly,
    asyncRoute(async (request, response) => {
      const { email: address } = parseBody(emailBody, request.body);
      try {
        await service.resendVerification(address);
      } catch (error) {
        if (error instanceof MailDeliveryError)
          throw new HttpError(503, "MAIL_UNAVAILABLE", "Verification email unavailable");
        throw error;
      }
      response.status(202).json({ status: "accepted" });
    }),
  );

  router.post(
    "/verify-email",
    limited(10),
    jsonOnly,
    asyncRoute(async (request, response) => {
      const { token } = parseBody(tokenBody, request.body);
      if (!(await service.verifyEmail(token)))
        throw new HttpError(400, "INVALID_TOKEN", "Invalid or expired token");
      response.json({ state: "verified" });
    }),
  );

  router.post(
    "/login",
    limited(10),
    jsonOnly,
    asyncRoute(async (request, response) => {
      const { email: address, password } = parseBody(loginBody, request.body);
      const result = await service.login(address, password);
      if (!result)
        throw new HttpError(401, "INVALID_CREDENTIALS", "Invalid email or password");
      response.cookie(name, result.token, {
        ...cookieOptions,
        maxAge: sessionLifetimeMs,
      });
      response.json(sessionResponse(result.session));
    }),
  );

  router.get("/session", authenticated, (_request, response) => {
    const session = activeSession(response);
    if (!session) throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
    response.json(sessionResponse(session));
  });

  router.post(
    "/logout",
    jsonOnly,
    asyncRoute(async (request, response) => {
      parseBody(emptyBody, request.body);
      const token = sessionCookieToken(request.headers.cookie, name);
      if (token) await service.logout(token);
      response.clearCookie(name, cookieOptions);
      response.status(204).end();
    }),
  );
  return router;
}
