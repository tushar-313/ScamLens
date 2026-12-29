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
      return "PostgreSQL is not connected yet. You can still test the local PQC Sandbox below.";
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
    <section
      className="rounded-xl border border-aegis-border bg-aegis-panel p-6"
      aria-label="Account access"
    >
      <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-aegis-gold">
        Account Access
      </h2>
      {notice && (
        <p
          role="status"
          className="mt-4 rounded-lg border border-aegis-gold/35 bg-aegis-gold/10 px-3.5 py-2.5 text-sm text-aegis-gold-soft"
        >
          {notice}
        </p>
      )}
      {session ? (
        <div className="mt-5 space-y-4">
          <p className="text-sm text-zinc-200">
            {session.state === "registered"
              ? "Account registered. Complete PQC key setup below to unlock your evidence vault."
              : "Account setup complete. Unlock your PQC vault with your 24-word recovery phrase."}
          </p>
          <p className="font-mono text-xs text-aegis-muted">
            Session expires {new Date(session.expiresAt).toLocaleString()}.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void logout()}
            className="rounded-lg border border-aegis-border px-4 py-2 text-sm text-zinc-200 transition hover:border-aegis-gold hover:text-aegis-gold disabled:opacity-50"
          >
            Sign out
          </button>
        </div>
      ) : (
        <div className="mt-5">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setMode("login")}
              aria-pressed={mode === "login"}
              className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                mode === "login"
                  ? "bg-aegis-gold text-black"
                  : "border border-aegis-border text-zinc-300 hover:border-aegis-gold/50"
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              aria-pressed={mode === "register"}
              className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                mode === "register"
                  ? "bg-aegis-gold text-black"
                  : "border border-aegis-border text-zinc-300 hover:border-aegis-gold/50"
              }`}
            >
              Register
            </button>
          </div>
          <form
            onSubmit={(event) => void submit(event)}
            className="mt-5 space-y-4"
          >
            <label className="block text-sm text-zinc-300">
              Email
              <input
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-aegis-border bg-black/70 px-3.5 py-2.5 text-white focus:border-aegis-gold focus:outline-none"
              />
            </label>
            <label className="block text-sm text-zinc-300">
              Password
              <input
                type="password"
                autoComplete={
                  mode === "register" ? "new-password" : "current-password"
                }
                required
                minLength={mode === "register" ? 12 : undefined}
                maxLength={128}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-aegis-border bg-black/70 px-3.5 py-2.5 text-white focus:border-aegis-gold focus:outline-none"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="gold-button rounded-lg px-5 py-2.5 text-sm font-bold transition disabled:opacity-50"
            >
              {busy
                ? "Working…"
                : mode === "login"
                  ? "Sign in"
                  : "Create account"}
            </button>
          </form>
        </div>
      )}
    </section>
  );
}
