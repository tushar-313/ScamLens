import { config } from "dotenv";
import { Pool } from "pg";
import { createApp } from "./app.js";
import { createMailProvider } from "./auth/mail.js";
import { getDummyVerifier } from "./auth/password.js";
import { AuthRepository } from "./auth/repository.js";
import { AuthService } from "./auth/service.js";
import { readConfig } from "./config/env.js";
import { runMigrations } from "./db/migrations.js";

config({ path: new URL("../.env", import.meta.url) });
const settings = readConfig();
const pool = new Pool({ connectionString: settings.DATABASE_URL });

try {
  await runMigrations(pool);
  await getDummyVerifier();
  const repository = new AuthRepository(pool);
  const service = new AuthService(repository, createMailProvider(settings));
  const app = createApp(settings, repository, service);
  app.listen(settings.PORT, settings.HOST, () =>
    console.info(`Backend listening on ${settings.HOST}:${settings.PORT}`),
  );
} catch {
  // Connection and provider errors can contain credentials; keep startup output generic.
  console.error("Backend startup failed");
  await pool.end();
  process.exitCode = 1;
}
