import { describe, expect, it } from "vitest";
import { checkVersion, genericCompare, matchesExpression, comparatorFor } from "../src/versions.js";

describe("comparación de versiones", () => {
  it("genérica (Maven/NuGet)", () => {
    expect(genericCompare("2.15.0", "2.14.1")).toBeGreaterThan(0);
    expect(genericCompare("2.0-beta1", "2.0")).toBeLessThan(0);
    expect(genericCompare("2.0-rc1", "2.0-beta2")).toBeGreaterThan(0);
    expect(genericCompare("1.0", "1.0.0")).toBe(0);
    expect(genericCompare("1.10", "1.9")).toBeGreaterThan(0);
  });
  it("PEP 440 y semver", () => {
    expect(comparatorFor("PyPI").cmp("1.0rc1", "1.0")).toBeLessThan(0);
    expect(comparatorFor("PyPI").cmp("0.21.1", "0.21.0.post1")).toBeGreaterThan(0);
    expect(comparatorFor("npm").cmp("1.2.3-beta.1", "1.2.3")).toBeLessThan(0);
    expect(comparatorFor("Go").cmp("v1.22.3", "1.22.10")).toBeLessThan(0);
  });
  it("expresiones de GHSA", () => {
    const cmp = comparatorFor("PyPI").cmp;
    expect(matchesExpression("0.21.0", ">= 0.20.1, < 0.21.1", cmp)).toBe(true);
    expect(matchesExpression("0.21.1", ">= 0.20.1, < 0.21.1", cmp)).toBe(false);
    expect(matchesExpression("2.0.0", "= 2.0.0", cmp)).toBe(true);
  });
});

describe("checkVersion", () => {
  it("rango GHSA con versión corregida (hermes-agent, PyPI)", () => {
    const e = [{ ecosystem: "PyPI", ranges: [{ type: "ECOSYSTEM" as const, expression: ">= 0.20.1, < 0.21.1", fixed: "0.21.1" }], fixedVersions: ["0.21.1"] }];
    expect(checkVersion("0.21.0", e)).toMatchObject({ status: "affected", fixedIn: "0.21.1", approximate: false });
    expect(checkVersion("0.21.1", e).status).toBe("not_affected");
    expect(checkVersion("0.19.0", e).status).toBe("not_affected");
  });
  it("eventos OSV (Log4j en Maven) con varios rangos", () => {
    const e = [
      {
        ecosystem: "Maven",
        ranges: [
          { type: "ECOSYSTEM" as const, introduced: "2.13.0", fixed: "2.15.0" },
          { type: "ECOSYSTEM" as const, introduced: "2.0-beta9", fixed: "2.12.2" },
        ],
        fixedVersions: ["2.15.0", "2.12.2"],
      },
    ];
    expect(checkVersion("2.14.1", e)).toMatchObject({ status: "affected", fixedIn: "2.15.0", approximate: true });
    expect(checkVersion("2.12.1", e)).toMatchObject({ status: "affected", fixedIn: "2.12.2" });
    expect(checkVersion("2.17.0", e).status).toBe("not_affected");
    expect(checkVersion("1.2.17", e).status).toBe("not_affected");
  });
  it("introduced 0 y last_affected", () => {
    const e = [{ ecosystem: "npm", ranges: [{ type: "SEMVER" as const, introduced: "0", lastAffected: "1.4.2" }] }];
    expect(checkVersion("1.4.2", e).status).toBe("affected");
    expect(checkVersion("1.4.3", e).status).toBe("not_affected");
  });
  it("sin datos de versión es desconocido", () => {
    expect(checkVersion("1.0", [{ ecosystem: "npm" }]).status).toBe("unknown");
  });
});
