import { useEffect, useState, type FormEvent } from "react";
import {
  authApi,
  AuthApiError,
  type AccountSession,
} from "../../services/auth";

type Mode = "login" | "register";

interface Props {
  onSessionChange?: (session: AccountSession | null) => void;
}

function errorMessage(error: unknown): string {
  if (error instanceof AuthApiError) {
    if (error.code === "INVALID_CREDENTIALS")
      return "Invalid email or password.";
    if (error.code === "RATE_LIMITED")
      return "Too many attempts. Try again later.";
    if (error.code === "INVALID_REQUEST")
      return "Check the email and password fields.";
    if (error.code === "DATABASE_UNAVAILABLE")
      return "Account storage is not connected right now. The proof checker and local lock test still work.";
  }
  return "The request could not be completed. Try again later.";
}

export default function AuthPanel({ onSessionChange }: Props) {
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [session, setSession] = useState<AccountSession | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void authApi
      .session()
      .then((next) => {
        setSession(next);
        onSessionChange?.(next);
      })
      .catch(() => {
        setSession(null);
        onSessionChange?.(null);
      });
  }, [onSessionChange]);

  useEffect(() => {
    if (!session) return;
    const remaining = new Date(session.expiresAt).getTime() - Date.now();
    if (remaining <= 0) {
      setSession(null);
      onSessionChange?.(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setSession(null);
      onSessionChange?.(null);
    }, remaining);
    return () => window.clearTimeout(timer);
  }, [session, onSessionChange]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setNotice("");
    try {
      if (mode === "register") {
        await authApi.register(email, password);
        setNotice("If this account was created, you can sign in now.");
        setMode("login");
      } else {
        const nextSession = await authApi.login(email, password);
        setSession(nextSession);
        onSessionChange?.(nextSession);
      }
    } catch (error) {
      setNotice(errorMessage(error));
    } finally {
      setPassword("");
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    setNotice("");
    try {
      await authApi.logout();
      setSession(null);
      onSessionChange?.(null);
      setNotice("Signed out.");
    } catch (error) {
      setNotice(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="ui-panel p-6" aria-label="Account access">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-aegis-text">Account access</h2>
        {!session && (
          <div className="flex gap-1">
            <button
              type="button"
              onClick={() => setMode("login")}
              aria-pressed={mode === "login"}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                mode === "login"
                  ? "bg-aegis-gold/15 text-aegis-gold-soft"
                  : "text-aegis-muted hover:text-aegis-text"
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              aria-pressed={mode === "register"}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                mode === "register"
                  ? "bg-aegis-gold/15 text-aegis-gold-soft"
                  : "text-aegis-muted hover:text-aegis-text"
              }`}
            >
              Register
            </button>
          </div>
        )}
      </div>

      {notice && (
        <p
          role="status"
          className="mt-4 rounded-lg border border-aegis-gold/30 bg-aegis-gold/10 px-3.5 py-2.5 text-xs text-aegis-gold-soft"
        >
          {notice}
        </p>
      )}

      {session ? (
        <div className="mt-5 space-y-4">
          <p className="text-sm text-aegis-secondary">
            {session.state === "registered"
              ? "Account registered. Complete key setup to unlock the vault."
              : "Key setup complete. Enter your 24-word recovery phrase to unlock."}
          </p>
          <p className="tabular text-xs text-aegis-muted">
            Session expires {new Date(session.expiresAt).toLocaleString()}.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void logout()}
            className="ui-btn-secondary"
          >
            Sign out
          </button>
        </div>
      ) : (
        <form
          onSubmit={(event) => void submit(event)}
          className="mt-5 space-y-4"
        >
          <div>
            <label htmlFor="auth-email" className="ui-label">
              Email
            </label>
            <input
              id="auth-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              className="ui-input px-3.5 py-2"
            />
          </div>
          <div>
            <label htmlFor="auth-password" className="ui-label">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              autoComplete={
                mode === "register" ? "new-password" : "current-password"
              }
              required
              minLength={mode === "register" ? 12 : undefined}
              maxLength={128}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="ui-input px-3.5 py-2"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="ui-btn-primary"
          >
            {busy
              ? "Working…"
              : mode === "login"
                ? "Sign in"
                : "Create account"}
          </button>
        </form>
      )}
    </section>
  );
}
