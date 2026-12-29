import { config } from "dotenv";
import { Pool } from "pg";
import { createApp } from "./app.js";
import { getDummyVerifier } from "./auth/password.js";
import { AuthRepository } from "./auth/repository.js";
import { AuthService } from "./auth/service.js";
import { readConfig } from "./config/env.js";
import { runMigrations } from "./db/migrations.js";
import { VaultKeySetRepository } from "./vault/keyset-repository.js";
import { VaultRecordRepository } from "./vault/record-repository.js";

config({ path: new URL("../.env", import.meta.url) });
const settings = readConfig();
const pool = new Pool({ connectionString: settings.DATABASE_URL });

try {
  await runMigrations(pool);
  await getDummyVerifier();
  const repository = new AuthRepository(pool);
  const service = new AuthService(repository);
  const keySetRepository = new VaultKeySetRepository(pool);
  const recordRepository = new VaultRecordRepository(pool);
  const app = createApp(
    settings,
    repository,
    service,
    keySetRepository,
    recordRepository,
  );
  app.listen(settings.PORT, settings.HOST, () =>
    console.info(`Backend listening on ${settings.HOST}:${settings.PORT}`),
  );
} catch {
  // Connection errors can contain credentials; keep startup output generic.
  console.error("Backend startup failed");
  await pool.end();
  process.exitCode = 1;
}
