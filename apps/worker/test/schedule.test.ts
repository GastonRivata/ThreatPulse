import { describe, expect, it } from "vitest";
import { isDue, runPool } from "../src/schedule.js";

describe("isDue", () => {
  const now = new Date("2026-12-19T12:00:00Z");
  it("una fuente sin corridas siempre está vencida", () => expect(isDue("1d", null, now)).toBe(true));
  it("respeta el intervalo con 5 minutos de margen", () => {
    expect(isDue("1h", new Date("2026-12-19T11:03:00Z"), now)).toBe(true); // 57 min
    expect(isDue("1h", new Date("2026-12-19T11:10:00Z"), now)).toBe(false); // 50 min
    expect(isDue("6h", new Date("2026-12-19T07:00:00Z"), now)).toBe(false);
    expect(isDue("15m", new Date("2026-12-19T11:59:00Z"), now)).toBe(false);
    expect(isDue("15m", new Date("2026-12-19T11:50:00Z"), now)).toBe(true);
  });
});

describe("runPool", () => {
  it("limita la concurrencia y aísla los errores", async () => {
    let active = 0;
    let peak = 0;
    const res = await runPool([1, 2, 3, 4, 5, 6], 2, async (n) => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 5));
      active--;
      if (n === 3) throw new Error("falla 3");
      return n * 10;
    });
    expect(peak).toBe(2);
    expect(res.map((r) => r.status)).toEqual(["fulfilled", "fulfilled", "rejected", "fulfilled", "fulfilled", "fulfilled"]);
    expect(res[5]).toEqual({ status: "fulfilled", value: 60 });
  });
});
