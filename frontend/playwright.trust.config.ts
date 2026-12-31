import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/trust",
  workers: 1,
  reporter: "list",
  use: { baseURL: "http://127.0.0.1:4175", trace: "off" },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "mobile", use: { ...devices["iPhone 13"] } },
  ],
  webServer: [
    {
      command: "npm run dev -- --port 4175 --strictPort",
      env: { VITE_API_BASE_URL: "http://127.0.0.1:4312" },
      url: "http://127.0.0.1:4175",
      reuseExistingServer: false,
    },
    {
      command: "node backend/dist/server.js",
      cwd: "..",
      env: {
        DATABASE_URL: "",
        NODE_ENV: "test",
        HOST: "127.0.0.1",
        PORT: "4312",
        FRONTEND_ORIGIN: "http://127.0.0.1:4175",
        AI_ENGINE_URL: "http://127.0.0.1:8312",
        ENABLE_RDAP_LOOKUP: "false",
      },
      url: "http://127.0.0.1:4312/health",
      reuseExistingServer: false,
    },
    {
      command: `${process.env.AEGIS_TEST_PYTHON ?? ".venv/bin/python"} -m uvicorn app.main:app --host 127.0.0.1 --port 8312 --no-access-log`,
      cwd: "../ai-engine",
      env: { GROQ_API_KEY: "", OPENAI_API_KEY: "", GEMINI_API_KEY: "" },
      url: "http://127.0.0.1:8312/health",
      reuseExistingServer: false,
    },
  ],
});
