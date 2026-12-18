import { describe, expect, it } from "vitest";
import { hashPassword, verifyPassword } from "../lib/password";
import { clientIp, forgiveHit, rateLimit, resetRateLimits } from "../lib/rate-limit";

describe("contraseñas", () => {
  it("verifica la correcta y rechaza otras, sin '$' en el hash", async () => {
    const hash = await hashPassword("una clave larga");
    expect(hash).toMatch(/^scrypt:32768:8:1:[\w-]+:[\w-]+$/);
    expect(await verifyPassword("una clave larga", hash)).toBe(true);
    expect(await verifyPassword("otra clave", hash)).toBe(false);
  });

  it("rechaza hashes ausentes, mal formados o con parámetros abusivos", async () => {
    expect(await verifyPassword("x", undefined)).toBe(false);
    expect(await verifyPassword("x", "texto-plano")).toBe(false);
    expect(await verifyPassword("x", "scrypt:4194304:8:1:AAAA:AAAA")).toBe(false);
  });
});

describe("límite de intentos", () => {
  it("bloquea pasado el máximo y se libera al terminar la ventana", () => {
    resetRateLimits();
    const t0 = 1_000_000;
    for (let i = 0; i < 5; i++) expect(rateLimit("login:1.2.3.4", 5, 60_000, t0).ok).toBe(true);
    const blocked = rateLimit("login:1.2.3.4", 5, 60_000, t0 + 1000);
    expect(blocked).toEqual({ ok: false, retryAfterS: 59, remaining: 0 });
    expect(rateLimit("login:5.6.7.8", 5, 60_000, t0).ok).toBe(true);
    expect(rateLimit("login:1.2.3.4", 5, 60_000, t0 + 60_000).ok).toBe(true);
  });

  it("los intentos perdonados (ingresos correctos) no bloquean", () => {
    resetRateLimits();
    for (let i = 0; i < 10; i++) {
      expect(rateLimit("login:ok", 5, 60_000, 0).ok).toBe(true);
      forgiveHit("login:ok");
    }
  });

  it("toma la IP que agregó el proxy de confianza, no la que manda el cliente", () => {
    const h = new Headers({ "x-forwarded-for": "6.6.6.6, 203.0.113.9" });
    expect(clientIp(h, 1)).toBe("203.0.113.9");
    expect(clientIp(h, 2)).toBe("6.6.6.6");
    expect(clientIp(new Headers({ "x-forwarded-for": "203.0.113.9" }), 3)).toBe("203.0.113.9");
    expect(clientIp(new Headers())).toBe("local");
  });
});
