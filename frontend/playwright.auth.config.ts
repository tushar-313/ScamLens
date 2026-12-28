import { defineConfig, devices } from "@playwright/test";

const databaseUrl = process.env.TEST_DATABASE_URL;
if (!databaseUrl || !new URL(databaseUrl).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a disposable *_test database");

export default defineConfig({
  testDir: "./tests/auth",
  workers: 1,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:4174",
    trace: "off",
    screenshot: "off",
    video: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "npm run dev -- --port 4174 --strictPort",
      url: "http://127.0.0.1:4174/",
      reuseExistingServer: false,
    },
    {
      command: "npm run start -w backend",
      cwd: "..",
      env: {
        DATABASE_URL: databaseUrl,
        NODE_ENV: "test",
        HOST: "127.0.0.1",
        PORT: "3001",
        FRONTEND_ORIGIN: "http://127.0.0.1:4174",
        MAIL_PROVIDER: "dev",
        DEV_MAIL_DIR: ".dev-mail",
      },
      url: "http://127.0.0.1:3001/health",
      reuseExistingServer: false,
    },
  ],
});
