import { describe, expect, it } from "vitest";
import { buildCsp } from "@/lib/csp";
import { priorityBreakdown, readSteps } from "@/lib/explain";
import { safeHref } from "@/lib/format";
import { rangesText, shortVersion } from "@/lib/ranges";
import { safeBackPath } from "@/lib/safe-path";
import { toPrefixTsQuery } from "@/lib/search";

describe("seguridad", () => {
  it("safeHref solo deja http(s)", () => {
    expect(safeHref("javascript:alert(1)")).toBeUndefined();
    expect(safeHref("data:text/html,x")).toBeUndefined();
    expect(safeHref("no es url")).toBeUndefined();
    expect(safeHref("https://nvd.nist.gov/x")).toBe("https://nvd.nist.gov/x");
  });

  it("safeBackPath evita redirecciones abiertas", () => {
    expect(safeBackPath("/?q=1")).toBe("/?q=1");
    expect(safeBackPath("//evil.com")).toBe("/");
    expect(safeBackPath("https://evil.com")).toBe("/");
    expect(safeBackPath("/\\evil.com")).toBe("/");
    expect(safeBackPath("/x\r\nSet-Cookie: a")).toBe("/");
    expect(safeBackPath(null)).toBe("/");
  });

  it("CSP: scripts solo con nonce; sin unsafe-inline ni unsafe-eval en producción", () => {
    const csp = buildCsp("abc");
    expect(csp).toContain("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(csp).toContain("style-src 'self' 'nonce-abc'");
    expect(csp).not.toContain("unsafe");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
  });

  it("la búsqueda libre descarta operadores de tsquery", () => {
    expect(toPrefixTsQuery("log4j & !rce | (x)")).toBe("log4j:* & rce:* & x:*");
    expect(toPrefixTsQuery("  ")).toBeNull();
  });
});

describe("explicaciones", () => {
  it("el desglose de prioridad suma el puntaje", () => {
    const steps = [
      { rule: "band_p1", delta: 0, evidence: "CISA KEV" },
      { rule: "within_epss", delta: 8.6 },
      { rule: "within_cvss", delta: 0 },
      { rule: "within_exploit", delta: 0 },
    ];
    const out = priorityBreakdown("P1", 84, steps);
    expect(out[0]).toEqual({ rule: "band_p1", delta: 75, evidence: "CISA KEV" });
    expect(Math.round(out.reduce((a, s) => a + s.delta, 0))).toBe(84);
    expect(out.find((s) => s.rule === "within_exploit")).toBeUndefined();
  });
  it("readSteps ignora datos con otra forma", () => {
    expect(readSteps([{ rule: "kev", delta: 15 }, { nope: 1 }, "x"])).toEqual([{ rule: "kev", delta: 15, evidence: undefined }]);
    expect(readSteps(null)).toEqual([]);
  });
});

describe("rangos", () => {
  it("texto legible y hashes acortados", () => {
    expect(rangesText([{ type: "SEMVER", introduced: "2.0.0", fixed: "2.15.0" }])).toBe(">= 2.0.0, < 2.15.0");
    expect(rangesText([{ type: "ECOSYSTEM", introduced: "0", lastAffected: "1.0" }])).toBe("<= 1.0");
    expect(rangesText([{ type: "ECOSYSTEM", expression: ">= 1, < 2" }])).toBe(">= 1, < 2");
    expect(rangesText(null)).toBe("—");
    expect(shortVersion("40d96dd3afa09b380000fc92cb9a152200271d4d")).toBe("40d96dd3afa0");
  });
});
