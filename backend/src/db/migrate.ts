import { config as loadDotEnv } from "dotenv";
import { Pool } from "pg";
import { runMigrations } from "./migrations.js";

loadDotEnv({ path: new URL("../../.env", import.meta.url) });
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
try {
  await runMigrations(pool);
  console.info("Database migrations applied");
} finally {
  await pool.end();
}
