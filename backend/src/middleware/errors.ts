import type { ErrorRequestHandler, Response } from "express";

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export function sendError(
  response: Response,
  status: number,
  code: string,
  message: string,
): void {
  response.status(status).json({ error: { code, message } });
}

export const errorHandler: ErrorRequestHandler = (
  error: unknown,
  _request,
  response,
  _next,
) => {
  void _next;
  if (error instanceof HttpError) {
    sendError(response, error.status, error.code, error.message);
    return;
  }
  if (
    typeof error === "object" &&
    error !== null &&
    "type" in error &&
    error.type === "entity.too.large"
  ) {
    sendError(response, 413, "PAYLOAD_TOO_LARGE", "Request body is too large");
    return;
  }
  if (error instanceof SyntaxError) {
    sendError(response, 400, "INVALID_REQUEST", "Invalid request body");
    return;
  }
  if (
    typeof error === "object" &&
    error !== null &&
    "type" in error &&
    (error.type === "charset.unsupported" ||
      error.type === "encoding.unsupported")
  ) {
    sendError(
      response,
      415,
      "UNSUPPORTED_ENCODING",
      "Unsupported request encoding",
    );
    return;
  }
  // Never serialize exceptions: providers and parsers may include credentials.
  sendError(response, 500, "INTERNAL_ERROR", "An internal error occurred");
};
