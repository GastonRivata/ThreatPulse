import { expect, test, type Page } from "@playwright/test";

const titles = async (page: Page) => (await page.getByTestId("threat-table").locator("tbody tr td:nth-child(2) a").allInnerTexts()).sort();

test.beforeEach(async ({ page }) => {
  // Ningún diálogo debe abrirse: si un título con HTML se ejecutara, alert() fallaría el test.
  page.on("dialog", (d) => {
    throw new Error(`Se abrió un diálogo inesperado: ${d.message()}`);
  });
});

test("criterio: Python + PyPI + explotada + CVSS ≥ 7 desde el panel, con URL compartible", async ({ page, context }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));

  await page.goto("/");
  await expect(page.getByTestId("result-count")).toContainText("6 amenazas");

  await page.getByRole("checkbox", { name: "Python", exact: true }).check();
  await page.getByRole("checkbox", { name: "PyPI", exact: true }).check();
  await page.getByRole("group", { name: /Explotada/ }).getByRole("radio", { name: "Sí" }).check();
  await page.getByRole("button", { name: "Riesgo" }).or(page.getByText("Riesgo", { exact: true })).first().click();
  await page.getByLabel("CVSS mínimo").fill("7");
  await page.getByRole("button", { name: "Aplicar" }).first().click();

  await expect(page).toHaveURL(/\?lang=python&eco=PyPI&cvssMin=7&exploit=yes$/);
  await expect(page.getByTestId("result-count")).toContainText("2 amenazas");
  expect(await titles(page)).toEqual(["match-exploit: SQLi en pyfixture-orm", "match-kev: RCE en pyfixture-web"]);

  // La URL compartida reproduce la misma búsqueda en otra pestaña.
  const shared = page.url();
  const other = await context.newPage();
  await other.goto(shared);
  await expect(other.getByTestId("result-count")).toContainText("2 amenazas");
  await expect(other.getByRole("checkbox", { name: "PyPI", exact: true })).toBeChecked();

  // Quitar un filtro desde su chip.
  await other.getByRole("link", { name: "Quitar filtro Explotada" }).click();
  await expect(other).toHaveURL(/\?lang=python&eco=PyPI&cvssMin=7$/);
  await expect(other.getByTestId("result-count")).toContainText("3 amenazas");

  expect(errors.filter((e) => /Content Security Policy|Refused/.test(e))).toEqual([]);
});

test("la ficha muestra fuentes, confianza explicada, qué hacer, IoCs desactivados y verificador de versión", async ({ page }) => {
  await page.goto("/?q=CVE-2099-1001");
  await page.getByRole("link", { name: /match-kev/ }).click();
  await expect(page).toHaveURL(/\/amenaza\/cve-2099-1001$/);

  await expect(page.getByRole("heading", { level: 1 })).toHaveText("match-kev: RCE en pyfixture-web");
  await expect(page.getByTestId("sources")).toContainText("Fuentes (3)");
  for (const s of ["NVD", "GitHub Advisory Database", "CISA KEV"]) await expect(page.getByTestId("sources")).toContainText(s);

  const scores = page.getByTestId("scores");
  await scores.getByText("¿Por qué este puntaje?").click();
  await expect(scores).toContainText("Figura en CISA KEV");
  await expect(scores).toContainText("Confirmación de fuentes independientes");
  await scores.getByText("¿Por qué esta prioridad?").click();
  await expect(scores).toContainText("Banda P1");

  const todo = page.getByTestId("what-to-do");
  await expect(todo).toContainText("Apply mitigations per vendor instructions.");
  await expect(todo).toContainText("2.4.1");

  // IoCs: desactivados y nunca como enlaces.
  const iocs = page.getByTestId("iocs");
  await expect(iocs).toContainText("hxxp://malicioso[.]example[.]com/payload");
  await expect(iocs).toContainText("c2[.]example[.]net");
  await expect(iocs).toContainText("203[.]0[.]113[.]7");
  await expect(iocs.locator("a")).toHaveCount(0);
  await expect(page.locator('a[href^="javascript:"]')).toHaveCount(0);

  // Verificador de versión.
  const vc = page.getByTestId("version-check");
  await vc.getByLabel("Versión").fill("2.3.0");
  await vc.getByRole("button", { name: "Verificar" }).click();
  await expect(page.getByTestId("version-check").getByRole("status")).toContainText("está afectada");
  await expect(page.getByTestId("version-check").getByRole("status")).toContainText("2.4.1");
  await page.getByTestId("version-check").getByLabel("Versión").fill("2.4.1");
  await page.getByTestId("version-check").getByRole("button", { name: "Verificar" }).click();
  await expect(page.getByTestId("version-check").getByRole("status")).toContainText("no está dentro");
});

test("exportaciones: JSON con datos, STIX con indicadores y CSV con IoCs desactivados", async ({ request }) => {
  const json = await (await request.get("/amenaza/cve-2099-1001/exportar?formato=json")).json();
  expect(json.id).toBe("CVE-2099-1001");
  expect(json.kev.dateAdded).toBe("2099-01-05");
  expect(json.url).toBe("https://threatpulse.test/amenaza/cve-2099-1001");

  const stix = await (await request.get("/amenaza/cve-2099-1001/exportar?formato=stix")).json();
  expect(stix.type).toBe("bundle");
  const types = stix.objects.map((o: { type: string }) => o.type);
  expect(types.filter((t: string) => t === "indicator")).toHaveLength(4);
  expect(types).toContain("vulnerability");

  const csv = await (await request.get("/amenaza/cve-2099-1001/exportar?formato=csv")).text();
  expect(csv).toContain("hxxp://malicioso[.]example[.]com/payload");
  expect(csv).not.toContain("http://malicioso.example.com");

  const bad = await request.get("/amenaza/cve-2099-1001/exportar?formato=exe");
  expect(bad.status()).toBe(400);
});

test("HTML de las fuentes se muestra como texto y la CSP lleva nonce", async ({ page }) => {
  const res = await page.goto("/?q=CVE-2099-1006");
  const csp = res?.headers()["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
  expect(csp).not.toContain("'unsafe-inline'; img"); // scripts sin unsafe-inline
  await expect(page.getByRole("link", { name: "<img src=x onerror=alert(1)> XSS en el título" })).toBeVisible();
  await expect(page.locator("img[src=x]")).toHaveCount(0);
});

test("filtros inválidos se ignoran y se informan; idioma y tema se guardan", async ({ page }) => {
  await page.goto("/?cvssMin=abc&sev=critical");
  await expect(page.getByRole("status").first()).toContainText("cvssMin");
  await expect(page.getByTestId("result-count")).toContainText("amenazas");

  await page.goto("/");
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.getByTestId("result-count")).toContainText("6 threats");
  await page.getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Español" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "es");
});
