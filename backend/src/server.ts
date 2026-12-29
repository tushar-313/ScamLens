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

let pool: Pool | undefined;
let repository: AuthRepository | undefined;
let service: AuthService | undefined;
let keySetRepository: VaultKeySetRepository | undefined;
let recordRepository: VaultRecordRepository | undefined;

if (settings.DATABASE_URL) {
  pool = new Pool({ connectionString: settings.DATABASE_URL });
  try {
    await runMigrations(pool);
    await getDummyVerifier();
    repository = new AuthRepository(pool);
    service = new AuthService(repository);
    keySetRepository = new VaultKeySetRepository(pool);
    recordRepository = new VaultRecordRepository(pool);
    console.info("PostgreSQL connected; PQC Vault and Auth enabled");
  } catch {
    // Connection errors can contain credentials; keep output generic.
    console.warn(
      "PostgreSQL unavailable; starting Trust Gateway in stateless mode (Auth & PQC Vault disabled until DB is ready).",
    );
    await pool.end().catch(() => undefined);
    pool = undefined;
  }
} else {
  console.info(
    "DATABASE_URL not set; starting Trust Gateway in stateless mode (Auth & PQC Vault require PostgreSQL).",
  );
}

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
