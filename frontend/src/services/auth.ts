export type AccountState = "pending" | "verified" | "key-setup-complete";

export interface AccountSession {
  userId: string;
  state: AccountState;
  expiresAt: string;
}

const baseUrl =
  import.meta.env.VITE_API_BASE_URL ??
  (import.meta.env.DEV ? "http://127.0.0.1:3001" : undefined);

async function request<T>(path: string, body?: object): Promise<T> {
  if (!baseUrl) throw new Error("API URL is not configured");
  const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
    method: body === undefined ? "GET" : "POST",
    credentials: "include",
    headers:
      body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => undefined);
    const code =
      typeof payload === "object" &&
      payload !== null &&
      "error" in payload &&
      typeof payload.error === "object" &&
      payload.error !== null &&
      "code" in payload.error &&
      typeof payload.error.code === "string"
        ? payload.error.code
        : "REQUEST_FAILED";
    throw new AuthApiError(code);
  }
  return response.status === 204
    ? (undefined as T)
    : ((await response.json()) as T);
}

export class AuthApiError extends Error {
  constructor(readonly code: string) {
    super("Authentication request failed");
  }
}

export const authApi = {
  register: (email: string, password: string) =>
    request<{ status: "accepted" }>("/auth/register", { email, password }),
  resend: (email: string) =>
    request<{ status: "accepted" }>("/auth/verification-resend", { email }),
  verifyEmail: (token: string) =>
    request<{ state: "verified" }>("/auth/verify-email", { token }),
  login: (email: string, password: string) =>
    request<AccountSession>("/auth/login", { email, password }),
  session: () => request<AccountSession>("/auth/session"),
  logout: () => request<void>("/auth/logout", {}),
};
