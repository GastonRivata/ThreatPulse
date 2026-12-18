import { describe, expect, it } from "vitest";
import { intervalMs } from "../src/interval.js";
import { loadEnv } from "../src/env.js";

describe("intervalMs", () => {
  it("convierte unidades", () => {
    expect(intervalMs("15m")).toBe(900_000);
    expect(intervalMs("2h")).toBe(7_200_000);
    expect(intervalMs("1d")).toBe(86_400_000);
    expect(() => intervalMs("cada rato")).toThrow();
  });
});

describe("loadEnv", () => {
  it("trata claves vacías como ausentes y valida", () => {
    const env = loadEnv({ DATABASE_URL: "postgres://x", NVD_API_KEY: "  " });
    expect(env.NVD_API_KEY).toBeUndefined();
    expect(env.BACKFILL_DAYS).toBe(30);
    expect(() => loadEnv({})).toThrow(/DATABASE_URL/);
  });
});
