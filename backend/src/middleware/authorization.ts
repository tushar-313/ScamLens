import type { RequestHandler, Response } from "express";
import type { AuthRepository, ActiveSession } from "../auth/repository.js";
import { isCanonicalToken, tokenHash } from "../auth/tokens.js";
import { sendError } from "./errors.js";

export function cookieName(production: boolean): string {
  return production ? "__Host-aegis_session" : "aegis_session";
}

export function sessionCookieToken(
  cookieHeader: string | undefined,
  name: string,
): string | undefined {
  if (!cookieHeader) return undefined;
  const matches = cookieHeader
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`));
  if (matches.length !== 1) return undefined;
  const token = matches[0]?.slice(name.length + 1);
  return isCanonicalToken(token) ? token : undefined;
}

export function activeSession(response: Response): ActiveSession | undefined {
  return response.locals.auth as ActiveSession | undefined;
}

export function requireSession(
  repository: AuthRepository,
  name: string,
): RequestHandler {
  return (request, response, next) => {
    const token = sessionCookieToken(request.headers.cookie, name);
    if (!token) {
      sendError(response, 401, "UNAUTHENTICATED", "Authentication required");
      return;
    }
    void repository
      .findActiveSession(tokenHash(token))
      .then((session) => {
        if (!session) {
          sendError(
            response,
            401,
            "UNAUTHENTICATED",
            "Authentication required",
          );
          return;
        }
        response.locals.auth = session;
        next();
      })
      .catch(next);
  };
}

export const requireVerified: RequestHandler = (_request, response, next) => {
  const session = activeSession(response);
  if (!session) {
    sendError(response, 401, "UNAUTHENTICATED", "Authentication required");
    return;
  }
  if (session.state === "pending") {
    sendError(
      response,
      403,
      "ACCOUNT_NOT_VERIFIED",
      "Verified account required",
    );
    return;
  }
  next();
};

export const requireKeySetupComplete: RequestHandler = (
  _request,
  response,
  next,
) => {
  const session = activeSession(response);
  if (!session) {
    sendError(response, 401, "UNAUTHENTICATED", "Authentication required");
    return;
  }
  if (session.state !== "key-setup-complete") {
    sendError(response, 403, "KEY_SETUP_REQUIRED", "Key setup required");
    return;
  }
  next();
};
