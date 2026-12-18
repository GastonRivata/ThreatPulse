import { execFileSync } from "node:child_process";
import path from "node:path";
import { expect, test } from "@playwright/test";

/** Corre una fuente simulada por el mismo camino que el worker (ver apps/worker/test/e2e-job.ts). */
const forceJob = (cve: string, title: string) =>
  execFileSync("pnpm", ["--filter", "@threatpulse/worker", "job:e2e", cve, title], {
    cwd: path.resolve(import.meta.dirname, "../../.."),
    env: process.env,
    encoding: "utf8",
  });

test("criterio: forzar un job y ver la amenaza aparecer en el panel sin recargar", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  let navigations = 0;
  page.on("framenavigated", (f) => f === page.mainFrame() && navigations++);

  await page.goto("/panel");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-status", "live");
  await expect(page.getByTestId("kpi-24h")).toBeVisible();
  const navsBefore = navigations;

  expect(forceJob("CVE-2099-7777", "Falla crítica de prueba en vivo")).toContain('"status":"success"');

  const item = page.getByTestId("live-feed").getByRole("listitem").filter({ hasText: "Falla crítica de prueba en vivo" });
  await expect(item).toBeVisible({ timeout: 20_000 });
  await expect(item).toContainText("Nueva");
  await expect(item.getByRole("link")).toHaveAttribute("href", "/amenaza/cve-2099-7777");
  expect(navigations).toBe(navsBefore); // no hubo recarga
  expect(errors.filter((e) => /Content Security Policy|Refused/.test(e))).toEqual([]);
});

test("el listado avisa que hay amenazas nuevas y las muestra al pedirlo", async ({ page }) => {
  await page.goto("/?sort=recent");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-status", "live");
  forceJob("CVE-2099-7778", "Segunda falla de prueba en vivo");
  const banner = page.getByTestId("new-threats");
  await expect(banner).toHaveText(/Hay 1 amenaza nueva/, { timeout: 20_000 });
  await banner.click();
  await expect(page.getByTestId("threat-table")).toContainText("Segunda falla de prueba en vivo");
  await expect(banner).toBeHidden();
});

test("SSE: reconexión con Last-Event-ID recupera lo perdido", async ({ request, baseURL }) => {
  // El último evento guardado es el de la corrida anterior; pedir desde el id 0 lo devuelve.
  const ctrl = new AbortController();
  const res = await fetch(`${baseURL}/api/eventos`, { headers: { "last-event-id": "0" }, signal: ctrl.signal });
  expect(res.headers.get("content-type")).toContain("text/event-stream");
  const reader = res.body!.getReader();
  let text = "";
  const deadline = Date.now() + 10_000;
  while (!text.includes("Segunda falla de prueba en vivo") && Date.now() < deadline) {
    const { value, done } = await reader.read();
    if (done) break;
    text += new TextDecoder().decode(value);
  }
  ctrl.abort();
  expect(text).toMatch(/^retry: 5000/m);
  expect(text).toMatch(/event: threat\ndata: .*Segunda falla de prueba en vivo/);
  expect(text).toMatch(/event: source\ndata: .*"sourceId":"e2e-live"/);
  void request;
});

test("el panel enlaza cada barra al listado filtrado", async ({ page }) => {
  await page.goto("/panel?rango=30d");
  const crit = page.getByRole("link", { name: /^Crítica: \d+ amenaza/ });
  await expect(crit).toBeVisible();
  await crit.click();
  await expect(page).toHaveURL(/[?&]sev=critical/);
  await expect(page).toHaveURL(/pubFrom=\d{4}-\d{2}-\d{2}/);
});
