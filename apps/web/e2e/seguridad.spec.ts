import { expect, test } from "@playwright/test";

/** Revisión de seguridad (fase 7): headers, CSP y el modo consulta de eventos en vivo. */

test("las páginas llevan CSP estricta con nonce y los headers de seguridad", async ({ request }) => {
  const res = await request.get("/");
  const h = res.headers();
  const csp = h["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
  expect(csp).not.toContain("unsafe-inline");
  expect(csp).not.toContain("unsafe-eval");
  for (const d of ["object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'"]) expect(csp).toContain(d);
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["referrer-policy"]).toBe("no-referrer");
  expect(h["strict-transport-security"]).toContain("max-age=63072000");
  expect(h["x-powered-by"]).toBeUndefined();
  // El nonce cambia en cada pedido.
  const again = (await request.get("/")).headers()["content-security-policy"];
  expect(again).not.toBe(csp);
});

test("la API y los feeds no sirven HTML ejecutable", async ({ request }) => {
  for (const path of ["/api/v1/fuentes", "/feeds/rss.xml", "/api/health"]) {
    const h = (await request.get(path)).headers();
    expect(h["content-security-policy"], path).toBe("default-src 'none'; frame-ancestors 'none'");
    expect(h["x-content-type-options"], path).toBe("nosniff");
  }
});

test("eventos en vivo por consulta: arranca en el último id y valida el parámetro", async ({ request }) => {
  const first = await request.get("/api/eventos?after=");
  expect(first.status()).toBe(200);
  const body = (await first.json()) as { lastId: string; events: unknown[] };
  expect(body.lastId).toMatch(/^\d+$/);
  expect(body.events).toEqual([]);
  expect(first.headers()["x-ratelimit-limit"]).toBeTruthy();

  const prev = String(Math.max(0, Number(body.lastId) - 2));
  const next = (await (await request.get(`/api/eventos?after=${prev}`)).json()) as { lastId: string; events: { id: string }[] };
  expect(next.events.length).toBeLessThanOrEqual(2);
  for (const e of next.events) expect(BigInt(e.id) > BigInt(prev)).toBe(true);

  const bad = await request.get("/api/eventos?after=1;drop");
  expect(bad.status()).toBe(400);
});

test("el login no revela si el email existe", async ({ page }) => {
  await page.goto("/ingresar");
  const errorFor = async (email: string) => {
    await page.getByLabel(/email/i).fill(email);
    await page.getByLabel(/contraseña/i).fill("incorrecta-123456");
    await page.getByRole("button", { name: /ingresar/i }).click();
    return page.getByTestId("login-error").innerText();
  };
  const unknown = await errorFor("nadie@example.org");
  const known = await errorFor("admin@threatpulse.test");
  expect(known).toBe(unknown);
});
