import { randomBytes, scryptSync } from "node:crypto";
import { defineConfig, devices } from "@playwright/test";

/**
 * Tests de punta a punta. Necesitan TEST_DATABASE_URL (base de test con migraciones aplicadas):
 * el setup la borra y carga datos de prueba. Por defecto usan el build de producción
 * (así se prueba la CSP real); con E2E_DEV=1 usan el servidor de desarrollo.
 */
const port = Number(process.env.E2E_PORT ?? 3200);
const dbUrl = process.env.TEST_DATABASE_URL ?? "";
const dev = process.env.E2E_DEV === "1";

/** Usuario admin de prueba (solo para e2e). Las alertas por email van a Mailpit (SMTP 1025, API 8025). */
export const E2E_ADMIN = { email: "admin@threatpulse.test", password: "clave-de-prueba-e2e" };
const salt = randomBytes(16);
const adminHash = ["scrypt", 16384, 8, 1, salt.toString("base64url"), scryptSync(E2E_ADMIN.password, salt, 32, { N: 16384, r: 8, p: 1 }).toString("base64url")].join(":");
process.env.AUTH_SECRET ??= randomBytes(32).toString("base64url");
process.env.SMTP_URL ??= "smtp://127.0.0.1:1025";
process.env.MAIL_FROM ??= "ThreatPulse <alertas@threatpulse.test>";
process.env.SITE_URL ??= "https://threatpulse.test";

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
  projects: [
    {
      name: "chrome",
      use: {
        ...devices["Desktop Chrome"],
        channel: process.env.PW_CHANNEL ?? "chrome",
        // PW_EXECUTABLE: usar un Chromium ya instalado en otra ruta (por ejemplo en CI o en un contenedor).
        launchOptions: process.env.PW_EXECUTABLE ? { executablePath: process.env.PW_EXECUTABLE } : {},
      },
    },
  ],
  webServer: {
    command: dev ? `next dev --port ${port}` : `next build && next start --port ${port}`,
    url: `http://127.0.0.1:${port}/api/health`,
    timeout: 240_000,
    reuseExistingServer: false,
    env: {
      DATABASE_URL: dbUrl,
      NEXT_TELEMETRY_DISABLED: "1",
      SITE_URL: process.env.SITE_URL,
      AUTH_SECRET: process.env.AUTH_SECRET,
      ADMIN_EMAIL: E2E_ADMIN.email,
      ADMIN_PASSWORD_HASH: adminHash,
    },
  },
});
