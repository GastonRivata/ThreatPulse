import "server-only";
import { prisma } from "@/lib/db";
import { forgiveHit, rateLimit, type RateLimitResult } from "@/lib/rate-limit";

/**
 * Límites de pedidos con almacenamiento elegible:
 * - "memory": un contador por proceso. Alcanza con un solo servidor (Docker, una VM).
 * - "postgres": tabla rate_limit compartida. Hace falta en plataformas serverless como Vercel,
 *   donde cada instancia tiene su propia memoria y un contador local no frena a nadie.
 * Por defecto usa Postgres si detecta Vercel (VERCEL=1) y memoria en el resto.
 */
export interface LimitCheck {
  key: string;
  max: number;
  windowMs: number;
}

export function limitStore(): "memory" | "postgres" {
  const v = process.env.RATE_LIMIT_STORE?.trim();
  if (v === "memory" || v === "postgres") return v;
  return process.env.VERCEL ? "postgres" : "memory";
}

/** Cuenta un pedido en cada clave, en una sola consulta. Si la base falla, cae al contador en memoria. */
export async function hitLimits(checks: LimitCheck[]): Promise<RateLimitResult[]> {
  if (limitStore() === "postgres") {
    try {
      const rows = await prisma.$queryRaw<{ key: string; count: number; reset_at: Date }[]>`
        INSERT INTO rate_limit (key, count, reset_at)
        SELECT k, 1, now() + make_interval(secs => ms / 1000.0)
        FROM unnest(${checks.map((c) => c.key)}::text[], ${checks.map((c) => c.windowMs)}::int[]) AS t(k, ms)
        ON CONFLICT (key) DO UPDATE SET
          count = CASE WHEN rate_limit.reset_at <= now() THEN 1 ELSE rate_limit.count + 1 END,
          reset_at = CASE WHEN rate_limit.reset_at <= now() THEN EXCLUDED.reset_at ELSE rate_limit.reset_at END
        RETURNING key, count, reset_at`;
      // Limpieza ocasional de ventanas vencidas.
      if (Math.random() < 0.01) void prisma.$executeRaw`DELETE FROM rate_limit WHERE reset_at < now() - interval '1 hour'`.catch(() => {});
      const byKey = new Map(rows.map((r) => [r.key, r]));
      const now = Date.now();
      return checks.map((c) => {
        const r = byKey.get(c.key);
        if (!r) return { ok: true, retryAfterS: Math.ceil(c.windowMs / 1000), remaining: c.max - 1 };
        return { ok: r.count <= c.max, retryAfterS: Math.max(1, Math.ceil((r.reset_at.getTime() - now) / 1000)), remaining: Math.max(0, c.max - r.count) };
      });
    } catch (err) {
      console.warn(JSON.stringify({ level: "warn", msg: "límite de pedidos: falló la base, uso memoria", err: (err as Error).message }));
    }
  }
  return checks.map((c) => rateLimit(c.key, c.max, c.windowMs));
}

/** Descuenta un pedido ya contado (por ejemplo, un ingreso correcto). */
export async function forgiveLimits(keys: string[]): Promise<void> {
  if (limitStore() === "postgres") {
    try {
      await prisma.$executeRaw`UPDATE rate_limit SET count = count - 1 WHERE key = ANY(${keys}::text[]) AND count > 0`;
      return;
    } catch {
      // cae a memoria
    }
  }
  for (const k of keys) forgiveHit(k);
}
