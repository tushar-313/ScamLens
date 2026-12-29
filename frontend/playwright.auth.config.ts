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
      env: { VITE_API_BASE_URL: "http://127.0.0.1:4311" },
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
        PORT: "4311",
        FRONTEND_ORIGIN: "http://127.0.0.1:4174",
      },
      url: "http://127.0.0.1:4311/health",
      reuseExistingServer: false,
    },
  ],
});
