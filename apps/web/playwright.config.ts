import { defineConfig } from "@playwright/test";

const url = process.env.QG_TEST_URL ?? "http://127.0.0.1:53000";
const executablePath = process.env.QG_CHROMIUM_PATH;

export default defineConfig({
  testDir: "./tests/browser",
  workers: 1,
  use: {
    baseURL: url,
    launchOptions: executablePath ? { executablePath } : undefined,
    trace: "retain-on-failure",
  },
  webServer: process.env.QG_TEST_URL ? undefined : {
    command: "npm run start -- --hostname 127.0.0.1 --port 53000",
    url,
    reuseExistingServer: false,
  },
});
