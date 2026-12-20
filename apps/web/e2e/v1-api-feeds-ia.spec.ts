import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { goodOutput, startFakeClaude } from "../../worker/test/fake-claude";
import { E2E_ADMIN } from "../playwright.config";

/**
 * Fase 6: resúmenes con IA (con y sin clave), API pública y feeds.
 * La API de Claude se reemplaza por un servidor local que responde como ella (ANTHROPIC_BASE_URL):
 * se prueba el camino real del SDK sin clave ni red. Corre después de los demás specs porque agrega resúmenes.
 */
const root = path.resolve(import.meta.dirname, "../../..");
// Asincrónico a propósito: el servidor falso corre en este mismo proceso y tiene que poder responder.
const runAi = async (env: Record<string, string | undefined>) => {
  const { stdout } = await promisify(execFile)("pnpm", ["--silent", "--filter", "@threatpulse/worker", "ai"], {
    cwd: root,
    env: { ...process.env, DATABASE_URL: process.env.TEST_DATABASE_URL, ANTHROPIC_API_KEY: undefined, ...env },
    encoding: "utf8",
    timeout: 120_000,
  });
  // Los logs de pino se escriben en paralelo y pueden salir después del resultado: se busca la línea del resultado.
  const line = stdout.trim().split("\n").reverse().find((l) => l.startsWith('{"enabled"'));
  if (!line) throw new Error(`Sin resultado de la IA en la salida:\n${stdout}`);
  return JSON.parse(line);
};

/** Cada test usa su propia IP (la que agrega el proxy, la última de X-Forwarded-For) para no compartir el límite. */
let ipCounter = 0;
const asIp = () => ({ "x-forwarded-for": `198.51.100.${++ipCounter}` });
const getJson = async (request: APIRequestContext, url: string, headers = asIp()) => {
  const res = await request.get(url, { headers });
  return { res, body: await res.json() };
};

async function login(page: Page) {
  await page.goto("/ingresar?volver=%2Fmis");
  await page.getByLabel("Email", { exact: true }).fill(E2E_ADMIN.email);
  await page.getByLabel("Contraseña").fill(E2E_ADMIN.password);
  await page.getByRole("button", { name: "Ingresar" }).click();
  await expect(page).toHaveURL(/\/mis$/);
}

test.describe.serial("resúmenes con IA", () => {
  test("criterio: sin ANTHROPIC_API_KEY no se genera nada y la ficha no muestra resumen", async ({ page }) => {
    expect(await runAi({})).toMatchObject({ enabled: false });
    await page.goto("/amenaza/cve-2099-1001");
    await expect(page.getByTestId("what-to-do")).toBeVisible();
    await expect(page.getByTestId("ai-summary")).toHaveCount(0);
    await expect(page.getByTestId("ai-steps")).toHaveCount(0);
  });

  test("criterio: con clave se generan resúmenes etiquetados y la API los expone", async ({ page, request }) => {
    const fake = await startFakeClaude(() => ({ text: goodOutput("Una falla crítica en pyfixture-web permite ejecutar código a distancia y se explota activamente. Detalles en http://evil.example.com") }));
    try {
      const out = await runAi({ ANTHROPIC_API_KEY: "clave-de-prueba", ANTHROPIC_BASE_URL: fake.url, AI_BANDS: "P1,P2,P3,P4" });
      expect(out).toMatchObject({ enabled: true, model: "claude-opus-5-5", failed: 0 });
      expect(out.generated).toBeGreaterThanOrEqual(1);
      const h = fake.requests[0]!.headers;
      expect(h["x-api-key"] ?? h.authorization).toContain("clave-de-prueba");
      // Una segunda pasada no vuelve a llamar: nada cambió.
      const calls = fake.requests.length;
      expect((await runAi({ ANTHROPIC_API_KEY: "clave-de-prueba", ANTHROPIC_BASE_URL: fake.url, AI_BANDS: "P1,P2,P3,P4" })).generated).toBe(0);
      expect(fake.requests.length).toBe(calls);
    } finally {
      await fake.close();
    }

    await page.goto("/amenaza/cve-2099-1001");
    const summary = page.getByTestId("ai-summary");
    await expect(summary).toContainText("Una falla crítica en pyfixture-web");
    await expect(summary).toContainText("hxxp://evil[.]example[.]com");
    await expect(summary.getByRole("link")).toHaveCount(0);
    await expect(page.getByTestId("ai-label")).toContainText("Generado con IA (claude-opus-5-5");
    await expect(page.getByTestId("ai-steps")).toContainText("Actualizá pyfixture-web a 2.4.1 o posterior.");
    await expect(page.getByTestId("ai-steps")).toContainText("Sugeridos con IA");

    const { body } = await getJson(request, "/api/v1/amenazas/cve-2099-1001");
    expect(body.data.ai_summary).toMatchObject({ model: "claude-opus-5-5", text: expect.stringContaining("pyfixture-web") });
    expect(body.data.remediations.filter((r: { origin: string }) => r.origin === "ai")).toHaveLength(2);
  });
});

test.describe("API pública", () => {
  test("criterio: el listado filtra igual que la web y pagina por cursor", async ({ request }) => {
    const all: string[] = [];
    let url: string | null = "/api/v1/amenazas?sort=recent&limit=2";
    let pages = 0;
    while (url) {
      const { res, body } = await getJson(request, url);
      expect(res.status()).toBe(200);
      expect(res.headers()["content-type"]).toContain("application/json");
      expect(res.headers()["x-ratelimit-limit"]).toBe("60");
      expect(res.headers()["access-control-allow-origin"]).toBe("*");
      expect(body.data.length).toBeLessThanOrEqual(2);
      all.push(...body.data.map((t: { id: string }) => t.id));
      url = body.pagination.next_url ? new URL(body.pagination.next_url).pathname + new URL(body.pagination.next_url).search : null;
      pages++;
    }
    const { body: one } = await getJson(request, "/api/v1/amenazas?sort=recent&limit=100");
    expect(all).toEqual(one.data.map((t: { id: string }) => t.id));
    expect(pages).toBe(Math.ceil(all.length / 2));

    const { body: filtered } = await getJson(request, "/api/v1/amenazas?lang=python&eco=PyPI&kev=yes&cvssMin=7");
    expect(filtered.data.map((t: { id: string }) => t.id)).toEqual(["cve-2099-1001"]);
    expect(filtered.data[0]).toMatchObject({ kev: true, severity: "critical", priority: { band: expect.stringMatching(/^P\d$/) } });
  });

  test("errores claros: parámetros inválidos, desconocidos, cursor roto y ficha inexistente", async ({ request }) => {
    const bad = await getJson(request, "/api/v1/amenazas?sev=zzz&foo=1&limit=500");
    expect(bad.res.status()).toBe(400);
    expect(bad.body.error).toMatchObject({ code: "invalid_params", details: { invalid: ["sev", "limit"], unknown: ["foo"] } });
    expect((await getJson(request, "/api/v1/amenazas?cursor=no-es-un-cursor")).res.status()).toBe(400);
    const missing = await getJson(request, "/api/v1/amenazas/cve-1999-0000");
    expect(missing.res.status()).toBe(404);
    expect(missing.body.error.code).toBe("not_found");
  });

  test("la ficha trae IoCs desactivados y sin tocar, y no hay XSS en los datos", async ({ request }) => {
    const { body } = await getJson(request, "/api/v1/amenazas/cve-2099-1001");
    const url = body.data.iocs.find((i: { type: string }) => i.type === "url");
    expect(url).toMatchObject({ value: "http://malicioso.example.com/payload", value_defanged: "hxxp://malicioso[.]example[.]com/payload" });
    const res = await request.get("/api/v1/amenazas/cve-2099-1006", { headers: asIp() });
    expect(res.headers()["content-security-policy"]).toContain("default-src 'none'");
    expect((await res.json()).data.title).toContain("<img src=x onerror=alert(1)>");
  });

  test("límite de pedidos por IP con 429 y Retry-After", async ({ request }) => {
    const headers = asIp();
    let last = await request.get("/api/v1/fuentes", { headers });
    expect(last.status()).toBe(200);
    for (let i = 0; i < 60; i++) last = await request.get("/api/v1/fuentes", { headers });
    expect(last.status()).toBe(429);
    expect(Number(last.headers()["retry-after"])).toBeGreaterThan(0);
    expect((await last.json()).error.code).toBe("rate_limited");
    // Otra IP no se ve afectada.
    expect((await request.get("/api/v1/fuentes", { headers: asIp() })).status()).toBe(200);
  });

  test("OpenAPI y la página de documentación", async ({ request, page }) => {
    const { body } = await getJson(request, "/api/v1/openapi.json");
    expect(body.openapi).toBe("3.1.0");
    expect(body.servers[0].url).toBe("https://threatpulse.test/api/v1");
    await page.goto("/desarrolladores");
    await expect(page.getByRole("heading", { name: "API y feeds", level: 1 })).toBeVisible();
    await expect(page.getByTestId("filters")).toContainText("cvssMin");
  });
});

test.describe("feeds", () => {
  test("criterio: RSS y Atom válidos para un lector, con ETag", async ({ request, page }) => {
    const rss = await request.get("/feeds/rss.xml?eco=PyPI", { headers: asIp() });
    expect(rss.status()).toBe(200);
    expect(rss.headers()["content-type"]).toBe("application/rss+xml; charset=utf-8");
    const rssText = await rss.text();
    const atomText = await (await request.get("/feeds/atom.xml?eco=PyPI", { headers: asIp() })).text();

    // Se parsean con el parser XML del navegador, como lo haría un lector.
    await page.goto("/desarrolladores");
    const parsed = await page.evaluate(([r, a]) => {
      const p = new DOMParser();
      const rd = p.parseFromString(r!, "application/xml");
      const ad = p.parseFromString(a!, "application/xml");
      return {
        errors: rd.getElementsByTagName("parsererror").length + ad.getElementsByTagName("parsererror").length,
        rssTitles: [...rd.querySelectorAll("item > title")].map((n) => n.textContent),
        rssLinks: [...rd.querySelectorAll("item > link")].map((n) => n.textContent),
        atomEntries: ad.getElementsByTagNameNS("http://www.w3.org/2005/Atom", "entry").length,
      };
    }, [rssText, atomText]);
    expect(parsed.errors).toBe(0);
    expect(parsed.rssTitles.some((t) => t?.includes("CVE-2099-1001"))).toBe(true);
    expect(parsed.rssLinks).toContain("https://threatpulse.test/amenaza/cve-2099-1001");
    expect(parsed.atomEntries).toBe(parsed.rssTitles.length);

    const again = await request.get("/feeds/rss.xml?eco=PyPI", { headers: { ...asIp(), "if-none-match": rss.headers().etag! } });
    expect(again.status()).toBe(304);
  });

  test("el título con HTML queda escapado en el XML", async ({ request }) => {
    const text = await (await request.get("/feeds/rss.xml?eco=npm", { headers: asIp() })).text();
    expect(text).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(text).not.toContain("<img");
  });

  test("cada vista guardada tiene su feed privado y se puede regenerar", async ({ page, request }) => {
    await login(page);
    await page.goto("/?eco=PyPI&kev=yes");
    await page.waitForLoadState("networkidle");
    await page.getByLabel("Nombre", { exact: true }).fill("PyPI explotadas");
    await page.getByRole("button", { name: "Guardar vista" }).click();
    await expect(page).toHaveURL(/\/mis\/vistas/);
    const rssInput = page.getByLabel("Enlace RSS de PyPI explotadas");
    const feedUrl = new URL(await rssInput.inputValue());
    expect(feedUrl.pathname).toMatch(/^\/feeds\/vista\/[0-9a-f]{64}\/rss\.xml$/);

    const res = await request.get(feedUrl.pathname, { headers: asIp() });
    expect(res.status()).toBe(200);
    expect(res.headers()["cache-control"]).toContain("private");
    const xml = await res.text();
    expect(xml).toContain("<title>ThreatPulse: PyPI explotadas</title>");
    expect(xml).toContain("CVE-2099-1001");
    expect(xml).not.toContain("jsfixture");

    await page.getByTestId("view-feeds").getByRole("button", { name: "Regenerar enlace" }).first().click();
    await expect(page.getByTestId("flash")).toContainText("dejó de funcionar");
    expect((await request.get(feedUrl.pathname, { headers: asIp() })).status()).toBe(404);
    expect(new URL(await page.getByLabel("Enlace RSS de PyPI explotadas").inputValue()).pathname).not.toBe(feedUrl.pathname);
  });
});
