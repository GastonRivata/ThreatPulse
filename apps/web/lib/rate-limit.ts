/**
 * Límite de intentos en memoria (ventana fija). Alcanza para un solo proceso de la web;
 * con varias réplicas conviene moverlo a Redis.
 */
const buckets = new Map<string, { count: number; resetAt: number }>();

export interface RateLimitResult {
  ok: boolean;
  /** Segundos hasta que se reinicia la ventana. */
  retryAfterS: number;
  remaining: number;
}

export function rateLimit(key: string, max: number, windowMs: number, now = Date.now()): RateLimitResult {
  if (buckets.size > 10_000) for (const [k, b] of buckets) if (b.resetAt <= now) buckets.delete(k);
  const b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { ok: true, retryAfterS: Math.ceil(windowMs / 1000), remaining: max - 1 };
  }
  b.count++;
  return { ok: b.count <= max, retryAfterS: Math.ceil((b.resetAt - now) / 1000), remaining: Math.max(0, max - b.count) };
}

/** Descuenta un intento ya contado (por ejemplo, un ingreso correcto). */
export function forgiveHit(key: string) {
  const b = buckets.get(key);
  if (b && b.count > 0) b.count--;
}

export function resetRateLimits() {
  buckets.clear();
}

/**
 * IP del cliente. Detrás de un proxy inverso, cada proxy agrega la IP que ve al final de X-Forwarded-For,
 * así que se toma la entrada que agregó el proxy de confianza más cercano (TRUST_PROXY_HOPS, por defecto 1)
 * y no la primera, que el cliente puede inventar. Sin proxy delante, el header lo controla el cliente:
 * por eso los límites también tienen un tope global.
 */
export function clientIp(h: Headers, hops = Number(process.env.TRUST_PROXY_HOPS ?? 1)): string {
  const list = (h.get("x-forwarded-for") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const n = Number.isInteger(hops) && hops > 0 ? hops : 1;
  return list[Math.max(0, list.length - n)] || h.get("x-real-ip") || "local";
}
