import AuthPanel from "./features/auth/AuthPanel";

export default function App() {
  return (
    <main className="mx-auto max-w-3xl px-6 py-20">
      <p className="mb-4 text-sm font-semibold uppercase tracking-widest text-cyan-400">
        Team Apex! · CodeSolstice '26
      </p>
      <h1 className="text-5xl font-bold tracking-tight">AEGIS VAULT</h1>
      <p className="mt-4 text-xl text-slate-300">
        Dual-Layer Zero-Trust Protection
      </p>
      <section className="mt-12 rounded-xl border border-slate-700 bg-slate-900 p-6">
        <h2 className="text-lg font-semibold">Secure account access</h2>
        <p className="mt-2 text-slate-400">
          Account registration and email verification are available. Encrypted
          vault storage, dynamic PIN entry, privacy detection, and attack
          experiments are still planned. Do not enter vault secrets.
        </p>
      </section>
      <AuthPanel />
    </main>
  );
}
