/**
 * Límite de intentos en memoria (ventana fija). Alcanza para un solo proceso de la web;
 * con varias réplicas conviene moverlo a Redis.
 */
const buckets = new Map<string, { count: number; resetAt: number }>();

export function rateLimit(key: string, max: number, windowMs: number, now = Date.now()): { ok: boolean; retryAfterS: number } {
  if (buckets.size > 10_000) for (const [k, b] of buckets) if (b.resetAt <= now) buckets.delete(k);
  const b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { ok: true, retryAfterS: 0 };
  }
  b.count++;
  return { ok: b.count <= max, retryAfterS: Math.ceil((b.resetAt - now) / 1000) };
}

/** Descuenta un intento ya contado (por ejemplo, un ingreso correcto). */
export function forgiveHit(key: string) {
  const b = buckets.get(key);
  if (b && b.count > 0) b.count--;
}

export function resetRateLimits() {
  buckets.clear();
}

/** IP del cliente según el proxy de confianza (la primera de X-Forwarded-For), o "local". */
export function clientIp(h: Headers): string {
  return h.get("x-forwarded-for")?.split(",")[0]?.trim() || h.get("x-real-ip") || "local";
}
