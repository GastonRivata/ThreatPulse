import { createPrismaClient } from "@threatpulse/db";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const url = process.env.TEST_DATABASE_URL;
const prisma = url ? createPrismaClient(url) : null;
vi.mock("server-only", () => ({}));
vi.mock("@/lib/db", () => ({ prisma }));

describe.skipIf(!url)("límites compartidos en Postgres", () => {
  beforeAll(async () => {
    process.env.RATE_LIMIT_STORE = "postgres";
    await prisma!.$executeRawUnsafe("TRUNCATE rate_limit");
  });
  afterAll(async () => {
    delete process.env.RATE_LIMIT_STORE;
    await prisma!.$disconnect();
  });

  it("cuenta por clave en una consulta, bloquea al pasar el máximo y perdona", async () => {
    const { forgiveLimits, hitLimits, limitStore } = await import("../lib/limits");
    expect(limitStore()).toBe("postgres");
    const checks = [{ key: "t:ip", max: 2, windowMs: 60_000 }, { key: "t:*", max: 10, windowMs: 60_000 }];
    const a = await hitLimits(checks);
    const b = await hitLimits(checks);
    expect(a.map((r) => r.ok)).toEqual([true, true]);
    expect(b[0]).toMatchObject({ ok: true, remaining: 0 });
    await forgiveLimits(["t:ip"]); // vuelve a 1
    expect((await hitLimits(checks))[0]!.ok).toBe(true);
    const d = await hitLimits(checks);
    expect(d[0]!.ok).toBe(false);
    expect(d[0]!.retryAfterS).toBeGreaterThan(50);
    expect(d[1]).toMatchObject({ ok: true, remaining: 6 });
  });

  it("reinicia la ventana vencida", async () => {
    const { hitLimits } = await import("../lib/limits");
    await prisma!.$executeRawUnsafe("UPDATE rate_limit SET reset_at = now() - interval '1 second' WHERE key = 't:ip'");
    const [r] = await hitLimits([{ key: "t:ip", max: 2, windowMs: 60_000 }]);
    expect(r).toMatchObject({ ok: true, remaining: 1 });
  });

  it("detecta Vercel por defecto", async () => {
    const { limitStore } = await import("../lib/limits");
    delete process.env.RATE_LIMIT_STORE;
    process.env.VERCEL = "1";
    expect(limitStore()).toBe("postgres");
    delete process.env.VERCEL;
    expect(limitStore()).toBe("memory");
    process.env.RATE_LIMIT_STORE = "postgres";
  });
});
