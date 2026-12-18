import { execFileSync } from "node:child_process";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { E2E_ADMIN } from "../playwright.config";

/**
 * Fase 5: usuarios, watchlists y alertas. El criterio usa Mailpit (docker compose up mailpit):
 * SMTP en 127.0.0.1:1025 y API en 127.0.0.1:8025.
 */
const MAILPIT = process.env.MAILPIT_API ?? "http://127.0.0.1:8025";

const runAlerts = () =>
  execFileSync("pnpm", ["--filter", "@threatpulse/worker", "alerts"], {
    cwd: path.resolve(import.meta.dirname, "../../.."),
    env: { ...process.env, DATABASE_URL: process.env.TEST_DATABASE_URL },
    encoding: "utf8",
  });

async function login(page: Page, back = "/mis") {
  await page.goto(`/ingresar?volver=${encodeURIComponent(back)}`);
  await page.getByLabel("Email", { exact: true }).fill(E2E_ADMIN.email);
  await page.getByLabel("Contraseña").fill(E2E_ADMIN.password);
  await page.getByRole("button", { name: "Ingresar" }).click();
  await expect(page).toHaveURL(new RegExp(`${back}$`));
}

type MailpitList = { messages: { ID: string; Subject: string; To: { Address: string }[] }[] };

test("sin sesión, Mi espacio pide ingresar y una contraseña errónea no entra", async ({ page }) => {
  await page.goto("/mis/alertas");
  await expect(page).toHaveURL(/\/ingresar\?volver=%2Fmis%2Falertas/);
  await page.getByLabel("Email", { exact: true }).fill(E2E_ADMIN.email);
  await page.getByLabel("Contraseña").fill("no-es-la-clave");
  await page.getByRole("button", { name: "Ingresar" }).click();
  await expect(page.getByTestId("login-error")).toContainText("incorrectos");
  await expect(page).toHaveURL(/\/ingresar/);
});

test("seguir una amenaza la agrega a Mi espacio", async ({ page }) => {
  await login(page);
  await page.goto("/amenaza/cve-2099-1002");
  const follow = page.getByTestId("follow");
  await expect(follow).toHaveAttribute("aria-pressed", "false");
  await follow.click();
  await expect(page.getByTestId("follow")).toHaveAttribute("aria-pressed", "true");
  await page.goto("/mis/siguiendo");
  await expect(page.getByRole("link", { name: /pyfixture-orm/ })).toBeVisible();
});

test("criterio: subir un manifiesto con una versión vulnerable y recibir la alerta en Mailpit", async ({ page, request }) => {
  const mailpit = await request.get(`${MAILPIT}/api/v1/messages`).catch(() => null);
  test.skip(!mailpit?.ok(), "Mailpit no está corriendo (docker compose up -d mailpit)");
  await request.delete(`${MAILPIT}/api/v1/messages`);

  await login(page);

  // 1. Watchlist desde un requirements.txt: una versión vulnerable, una ya corregida y un paquete sin datos.
  await page.goto("/mis/watchlists");
  await page.getByLabel("Nombre").fill("API de pagos");
  await page.getByLabel("Archivo de dependencias").setInputFiles({
    name: "requirements.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("# servicio de pagos\npyfixture-web==2.3.0\nPyFixture_CLI==3.1.0\nrequests==2.32.3\n"),
  });
  await page.getByRole("button", { name: "Guardar watchlist" }).click();
  await expect(page).toHaveURL(/\/mis\/watchlists\/[^/?]+\?ok=saved/);
  await expect(page.getByTestId("watchlist-summary")).toContainText("1 amenaza afecta tus versiones");
  const matches = page.getByTestId("watchlist-matches");
  await expect(matches).toContainText("pyfixture-web 2.3.0 → corregida en 2.4.1");
  await expect(matches).not.toContainText("pyfixture-cli"); // 3.1.0 ya tiene el parche

  // 2. Canal de email y regla atada a la watchlist.
  await page.goto("/mis/alertas");
  const emailForm = page.getByRole("form", { name: "Email" });
  await emailForm.getByLabel("Nombre").fill("Equipo de seguridad");
  await emailForm.getByLabel("Email de destino").fill("seguridad@threatpulse.test");
  await emailForm.getByRole("button", { name: "Agregar" }).click();
  await expect(page.getByTestId("channels")).toContainText("Equipo de seguridad");

  const ruleForm = page.locator("form").filter({ has: page.getByRole("button", { name: "Crear regla" }) });
  await ruleForm.getByLabel("Nombre").fill("Dependencias de pagos");
  await ruleForm.getByRole("combobox", { name: /^Watchlist/ }).selectOption({ label: "API de pagos" });
  await ruleForm.getByRole("button", { name: "Crear regla" }).click();
  await expect(page.getByTestId("rules")).toContainText("Dependencias de pagos");

  // 3. El worker evalúa y envía (mismo código que la cola "alerts", sin Redis).
  const out = JSON.parse(runAlerts().trim().split("\n").at(-1)!);
  expect(out.sent).toBeGreaterThanOrEqual(1);

  // 4. El mail llega a Mailpit con la amenaza de la watchlist y no con la ya corregida.
  await expect
    .poll(async () => ((await (await request.get(`${MAILPIT}/api/v1/messages`)).json()) as MailpitList).messages.length, { timeout: 15_000 })
    .toBeGreaterThan(0);
  const list = (await (await request.get(`${MAILPIT}/api/v1/messages`)).json()) as MailpitList;
  const mail = list.messages.find((m) => m.Subject.includes("Dependencias de pagos"))!;
  expect(mail.Subject).toBe("[ThreatPulse] Dependencias de pagos: 1 amenaza");
  expect(mail.To[0]!.Address).toBe("seguridad@threatpulse.test");
  const body = (await (await request.get(`${MAILPIT}/api/v1/message/${mail.ID}`)).json()) as { Text: string; HTML: string };
  expect(body.Text).toContain("CVE-2099-1001");
  expect(body.Text).toContain("pyfixture-web 2.3.0");
  expect(body.Text).toContain("https://threatpulse.test/amenaza/cve-2099-1001");
  expect(body.Text).not.toContain("CVE-2099-1003");

  // 5. El historial lo muestra como enviado y una segunda corrida no lo repite.
  await page.reload();
  const delivered = page.getByTestId("deliveries").getByRole("listitem").filter({ hasText: "RCE en pyfixture-web" });
  await expect(delivered).toContainText("enviada");
  await expect(delivered).toContainText("Dependencias de pagos → Equipo de seguridad");
  const again = JSON.parse(runAlerts().trim().split("\n").at(-1)!);
  expect(again.sent ?? 0).toBe(0);
});
