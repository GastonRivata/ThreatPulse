import { describe, expect, it } from "vitest";
import { parseFilters } from "@threatpulse/core";
import { buildOrderBy, buildWhere, normalizeCweId } from "@/lib/query";

const where = (qs: string) => buildWhere(parseFilters(new URLSearchParams(qs)).filters);
const and = (qs: string) => (where(qs).AND as object[]).slice(2); // sin las condiciones fijas (no fusionadas / no rechazadas)

describe("buildWhere", () => {
  it("sin filtros solo excluye fusionadas y rechazadas", () => {
    expect(where("")).toEqual({ AND: [{ mergedIntoId: null }, { isRejected: false }] });
  });

  it("criterio Python + PyPI + explotada + CVSS ≥ 7", () => {
    expect(and("lang=python&eco=PyPI&exploit=yes&cvssMin=7")).toEqual([
      { affected: { some: { language: { in: ["python"] }, ecosystem: { in: ["PyPI"] } } } },
      { OR: [{ cvss31Score: { gte: 7 } }, { cvss31Score: null, cvss40Score: { gte: 7 } }] },
      { OR: [{ isKev: true }, { hasPublicExploit: true }] },
    ]);
  });

  it("EPSS se recibe en porcentaje y se guarda como probabilidad", () => {
    expect(and("epssMin=10&epssMax=50")).toEqual([{ epssScore: { gte: 0.1, lte: 0.5 } }]);
  });

  it("OWASP se traduce a la lista de CWE mapeados", () => {
    const [cond] = and("owasp=A03") as { cwes: { some: { cweId: { in: string[] } } } }[];
    expect(cond!.cwes.some.cweId.in).toContain("CWE-79");
    expect(cond!.cwes.some.cweId.in).toContain("CWE-89");
  });

  it("CWE acepta número o id", () => {
    expect(normalizeCweId("79")).toBe("CWE-79");
    expect(normalizeCweId("cwe-89")).toBe("CWE-89");
    expect(and("cwe=79,CWE-89")).toEqual([{ cwes: { some: { cweId: { in: ["CWE-79", "CWE-89"] } } } }]);
  });

  it("fechas inclusivas por día y rechazadas a pedido", () => {
    const w = where("pubFrom=2026-01-01&pubTo=2026-01-31&rejected=yes").AND as object[];
    expect(w).toContainEqual({ isRejected: true });
    expect(w).toContainEqual({ publishedAt: { gte: new Date("2026-01-01T00:00:00.000Z"), lte: new Date("2026-01-31T23:59:59.999Z") } });
  });

  it("autenticación, interacción, fuente y nivel", () => {
    expect(and("auth=none&ui=required&source=nvd&tier=A")).toEqual([
      { privilegesRequired: "none" },
      { userInteraction: { in: ["required", "passive", "active"] } },
      { reports: { some: { sourceId: { in: ["nvd"] } } } },
      { reports: { some: { source: { tier: { in: ["A"] } } } } },
    ]);
  });

  it("restringe a ids precalculados", () => {
    expect(buildWhere({}, ["a", "b"]).AND).toContainEqual({ id: { in: ["a", "b"] } });
  });
});

describe("buildOrderBy", () => {
  it("por defecto ordena por prioridad, con desempate estable", () => {
    expect(buildOrderBy(undefined)[0]).toEqual({ priorityScore: "desc" });
    expect(buildOrderBy(undefined).at(-1)).toEqual({ id: "asc" });
  });
  it("CVSS pone los vacíos al final", () => {
    expect(buildOrderBy("cvss")[0]).toEqual({ cvss31Score: { sort: "desc", nulls: "last" } });
  });
});
