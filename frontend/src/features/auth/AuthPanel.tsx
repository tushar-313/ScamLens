import { useEffect, useState, type FormEvent } from "react";
import {
  authApi,
  AuthApiError,
  type AccountSession,
} from "../../services/auth";

type Mode = "login" | "register";

function errorMessage(error: unknown): string {
  if (error instanceof AuthApiError) {
    if (error.code === "INVALID_CREDENTIALS")
      return "Invalid email or password.";
    if (error.code === "RATE_LIMITED")
      return "Too many attempts. Try again later.";
    if (error.code === "INVALID_REQUEST")
      return "Check the email and password fields.";
  }
  return "The request could not be completed. Try again later.";
}

export default function AuthPanel() {
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [session, setSession] = useState<AccountSession | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    void authApi
      .session()
      .then(setSession)
      .catch(() => setSession(null));
  }, []);

  useEffect(() => {
    if (!session) return;
    const remaining = new Date(session.expiresAt).getTime() - Date.now();
    if (remaining <= 0) {
      setSession(null);
      return;
    }
    const timer = window.setTimeout(() => setSession(null), remaining);
    return () => window.clearTimeout(timer);
  }, [session]);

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
      setNotice("Signed out.");
    } catch (error) {
      setNotice(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      className="mt-10 rounded-xl border border-slate-700 bg-slate-900 p-6"
      aria-label="Account access"
    >
      <h2 className="text-xl font-semibold">Account access</h2>
      {notice && (
        <p role="status" className="mt-4 text-sm text-cyan-200">
          {notice}
        </p>
      )}
      {session ? (
        <div className="mt-5 space-y-4">
          <p className="text-slate-300">
            {session.state === "registered"
              ? "Account registered. Vault key setup is not available yet."
              : "Account setup complete. Vault access is not available in this build."}
          </p>
          <p className="text-xs text-slate-500">
            Session expires {new Date(session.expiresAt).toLocaleString()}.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void logout()}
            className="rounded-md border border-slate-600 px-4 py-2 text-sm hover:border-cyan-400 disabled:opacity-50"
          >
            Sign out
          </button>
        </div>
      ) : (
        <div className="mt-5">
          <div className="flex gap-4 text-sm">
            <button
              type="button"
              onClick={() => setMode("login")}
              aria-pressed={mode === "login"}
              className="text-cyan-300 hover:underline"
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              aria-pressed={mode === "register"}
              className="text-cyan-300 hover:underline"
            >
              Register
            </button>
          </div>
          <form
            onSubmit={(event) => void submit(event)}
            className="mt-5 space-y-4"
          >
            <label className="block text-sm text-slate-300">
              Email
              <input
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="mt-1 block w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-2 text-white"
              />
            </label>
            <label className="block text-sm text-slate-300">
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
                className="mt-1 block w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-2 text-white"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600 disabled:opacity-50"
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
