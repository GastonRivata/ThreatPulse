import { defineConfig, devices } from "@playwright/test";

/**
 * Tests de punta a punta. Necesitan TEST_DATABASE_URL (base de test con migraciones aplicadas):
 * el setup la borra y carga datos de prueba. Por defecto usan el build de producción
 * (así se prueba la CSP real); con E2E_DEV=1 usan el servidor de desarrollo.
 */
const port = Number(process.env.E2E_PORT ?? 3200);
const dbUrl = process.env.TEST_DATABASE_URL ?? "";
const dev = process.env.E2E_DEV === "1";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: "retain-on-failure",
    locale: "es-AR",
  },
  projects: [{ name: "chrome", use: { ...devices["Desktop Chrome"], channel: process.env.PW_CHANNEL ?? "chrome" } }],
  webServer: {
    command: dev ? `next dev --port ${port}` : `next build && next start --port ${port}`,
    url: `http://127.0.0.1:${port}/api/health`,
    timeout: 240_000,
    reuseExistingServer: false,
    env: { DATABASE_URL: dbUrl, NEXT_TELEMETRY_DISABLED: "1", SITE_URL: "https://threatpulse.test" },
  },
});
