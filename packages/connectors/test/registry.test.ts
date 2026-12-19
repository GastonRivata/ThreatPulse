import { describe, expect, it } from "vitest";
import { connectors, getConnector } from "../src/index.js";

/** Reglas que toda fuente registrada tiene que cumplir (sirve de red al agregar una nueva). */
describe("registro de conectores", () => {
  it("ids únicos y en minúsculas, y getConnector los encuentra", () => {
    const ids = connectors.map((c) => c.meta.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) {
      expect(id).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
      expect(getConnector(id)?.meta.id).toBe(id);
    }
    expect(getConnector("no-existe")).toBeUndefined();
  });

  it.each(connectors.map((c) => [c.meta.id, c.meta] as const))("%s: metadatos válidos", (_id, meta) => {
    expect(meta.name.trim()).not.toBe("");
    expect(meta.homepage).toMatch(/^https:\/\//);
    if (meta.termsUrl) expect(meta.termsUrl).toMatch(/^https:\/\//);
    expect(["A", "B", "C", "D"]).toContain(meta.tier);
    expect(meta.baseTrust).toBeGreaterThanOrEqual(0);
    expect(meta.baseTrust).toBeLessThanOrEqual(100);
    expect(meta.publisher.trim()).not.toBe("");
    expect(meta.every).toMatch(/^\d+[smhd]$/);
    expect(meta.rateLimit.max).toBeGreaterThan(0);
    expect(meta.rateLimit.perMs).toBeGreaterThan(0);
    if (meta.requiresKey) expect(meta.apiKeyEnv).toMatch(/^[A-Z][A-Z0-9_]+$/);
  });

  it("NVD y EPSS declaran la atribución que exigen sus términos", () => {
    expect(getConnector("nvd")?.meta.attribution).toMatch(/NVD/);
    expect(getConnector("epss")?.meta.attribution).toMatch(/FIRST|EPSS/);
  });
});
