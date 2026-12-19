import { describe, expect, it } from "vitest";
import { consolidate, type ConsolidationReport } from "../src/index.js";

const fetchedAt = new Date("2026-12-10T12:00:00Z");
const report = (r: Partial<ConsolidationReport> & Pick<ConsolidationReport, "sourceId">): ConsolidationReport => ({
  sourceName: r.sourceId,
  tier: "A",
  publisher: r.sourceId,
  title: "",
  fetchedAt,
  threatType: "vulnerability",
  claims: {},
  ...r,
});
const base = { identifiers: [{ scheme: "CVE" as const, value: "CVE-2026-0001" }], hasFixedVersion: false, hasPatchReference: false, hasExploitReference: false };

describe("consolidate", () => {
  it("elige cada campo de la fuente preferida y arma la línea de tiempo", () => {
    const c = consolidate({
      ...base,
      epss: { score: 0.8, percentile: 0.99, date: new Date("2026-12-11T00:00:00Z") },
      reports: [
        report({ sourceId: "bleepingcomputer", tier: "C", title: "Noticia sobre la falla", publishedAt: new Date("2026-12-01T10:00:00Z") }),
        report({
          sourceId: "nvd", title: "CVE-2026-0001", description: "Descripción técnica de NVD.",
          publishedAt: new Date("2026-12-02T00:00:00Z"), modifiedAt: new Date("2026-12-05T00:00:00Z"),
          claims: { cvss31: { score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", by: "nvd" } },
        }),
        report({ sourceId: "ghsa", title: "RCE en paquete-x", claims: { cvss31: { score: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }, patchAvailable: true }, publishedAt: new Date("2026-12-03T00:00:00Z") }),
        report({ sourceId: "cisa-kev", title: "Vendor Producto RCE", claims: { exploited: true, kev: { addedAt: "2026-12-06", dueDate: "2026-12-27", ransomware: true, requiredAction: "Aplicar parche" } } }),
      ],
    });
    expect(c.title).toBe("Vendor Producto RCE"); // KEV tiene prioridad para el título
    expect(c.summaryTechnical).toBe("Descripción técnica de NVD.");
    expect(c.cvss31?.score).toBe(9.8); // NVD antes que GHSA
    expect(c.severity).toBe("critical");
    expect(c.attackVector).toBe("network");
    expect(c.isKev).toBe(true);
    expect(c.kevRansomware).toBe(true);
    expect(c.kevDueDate?.toISOString()).toBe("2026-12-27T00:00:00.000Z");
    expect(c.hasPatch).toBe(true);
    expect(c.sourceCount).toBe(4);
    expect(c.publishedAt?.toISOString()).toBe("2026-12-01T10:00:00.000Z");
    expect(c.modifiedAt?.toISOString()).toBe("2026-12-05T00:00:00.000Z");
    expect(c.priority.label).toBe("P1");
    expect(c.epssPercentile).toBe(0.99);
    const kinds = c.timeline.map((t) => t.kind);
    expect(kinds[0]).toBe("first_signal");
    expect(c.timeline[0]!.sourceId).toBe("bleepingcomputer");
    expect(kinds).toEqual(expect.arrayContaining(["published", "patch_released", "kev_added"]));
    expect(c.timeline.find((t) => t.kind === "kev_added")?.note).toContain("2026-12-27");
  });

  it("sin CVSS usa la severidad declarada; un CVE rechazado queda en P4", () => {
    const c = consolidate({
      ...base,
      reports: [report({ sourceId: "cve-org", title: "Rechazado", claims: { severity: "high", rejected: true }, modifiedAt: new Date("2026-12-04T00:00:00Z") })],
    });
    expect(c.severity).toBe("high");
    expect(c.isRejected).toBe(true);
    expect(c.priority).toMatchObject({ score: 0, label: "P4" });
    expect(c.timeline.map((t) => t.kind)).toContain("rejected");
  });

  it("respeta ransomware si una fuente lo dice, si no el tipo más frecuente; un PoC sin verificar no es exploit", () => {
    const ransom = consolidate({ ...base, reports: [report({ sourceId: "a", title: "x", threatType: "malware" }), report({ sourceId: "b", title: "y", threatType: "ransomware" })] });
    expect(ransom.type).toBe("ransomware");
    const poc = consolidate({
      ...base,
      reports: [
        report({ sourceId: "a", title: "x", threatType: "malware" }),
        report({ sourceId: "b", title: "y", threatType: "malware" }),
        report({ sourceId: "github-poc", tier: "D", title: "PoC", threatType: "vulnerability", claims: { unverifiedPoc: true } }),
      ],
    });
    expect(poc.type).toBe("malware");
    expect(poc.hasPublicExploit).toBe(false);
    expect(poc.timeline.find((t) => t.kind === "poc_public")?.note).toBe("unverified");
  });

  it("falla sin reportes", () => {
    expect(() => consolidate({ ...base, reports: [] })).toThrow(/al menos un reporte/);
  });
});
