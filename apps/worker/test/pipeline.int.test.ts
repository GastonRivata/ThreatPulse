/**
 * Test de integración contra Postgres real. Corre si TEST_DATABASE_URL apunta a una base
 * con las migraciones aplicadas (se borra su contenido).
 */
import { describe, expect, it, beforeAll, afterAll } from "vitest";
import type { NormalizedReport, SourceMeta } from "@threatpulse/core";
import { createPrismaClient, type PrismaClient } from "@threatpulse/db";
import { ingestReport, rescorePending, upsertEpss } from "../src/pipeline.js";

const url = process.env.TEST_DATABASE_URL;
const meta = (id: string, publisher: string, tier: SourceMeta["tier"] = "A"): SourceMeta => ({
  id, name: id.toUpperCase(), homepage: "https://x", kind: "api", tier, baseTrust: 70, publisher, every: "1h", rateLimit: { max: 1, perMs: 1 },
});
const NVD = meta("nvd", "nist");
const GHSA = meta("ghsa", "github");
const OSV = meta("osv", "osv");
const KEV = meta("cisa-kev", "cisa");

const rep = (over: Partial<NormalizedReport>): NormalizedReport => ({
  externalId: "x", title: "t", threatType: "vulnerability", identifiers: [], claims: {}, ...over,
});

describe.skipIf(!url)("pipeline (integración)", () => {
  let prisma: PrismaClient;
  const metas = new Map([NVD, GHSA, OSV, KEV].map((m) => [m.id, m]));

  beforeAll(async () => {
    prisma = createPrismaClient(url);
    await prisma.$executeRawUnsafe(`TRUNCATE threat, source, epss_score, dedup_candidate, cwe, platform_event CASCADE`);
    for (const m of metas.values()) {
      await prisma.source.create({ data: { id: m.id, name: m.name, homepage: m.homepage, kind: m.kind, tier: m.tier, baseTrust: m.baseTrust, every: m.every } });
    }
  });
  afterAll(async () => prisma?.$disconnect());

  it("correlaciona por CVE, fusiona amenazas sueltas y recalcula puntajes", async () => {
    // 1) GHSA sin CVE todavía
    const a = await ingestReport(prisma, GHSA, rep({ externalId: "GHSA-aaaa-bbbb-cccc", title: "Bug en paquete", identifiers: [{ scheme: "GHSA", value: "GHSA-aaaa-bbbb-cccc" }], affected: [{ ecosystem: "PyPI", packageName: "demo", fixedVersions: ["1.2.3"] }], claims: { severity: "high", vendorAdvisory: true } }));
    // 2) NVD con el CVE
    const b = await ingestReport(prisma, NVD, rep({ externalId: "CVE-2099-0001", title: "CVE-2099-0001: algo", identifiers: [{ scheme: "CVE", value: "CVE-2099-0001" }], claims: { cvss31: { score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } } }));
    expect(a.isNewThreat && b.isNewThreat).toBe(true);
    expect(a.threatId).not.toBe(b.threatId);
    // 3) OSV une ambos identificadores → fusión
    const c = await ingestReport(prisma, OSV, rep({ externalId: "PYSEC-2099-1", publisher: "pypa", title: "x", identifiers: [{ scheme: "CVE", value: "CVE-2099-0001" }, { scheme: "GHSA", value: "GHSA-aaaa-bbbb-cccc" }, { scheme: "PYSEC", value: "PYSEC-2099-1" }] }));
    expect(c.threatId).toBe(a.threatId);
    const merged = await prisma.threat.findUnique({ where: { id: b.threatId } });
    expect(merged?.mergedIntoId).toBe(a.threatId);

    // 4) KEV y EPSS
    await ingestReport(prisma, KEV, rep({ externalId: "CVE-2099-0001", title: "Demo RCE", identifiers: [{ scheme: "CVE", value: "CVE-2099-0001" }], claims: { exploited: true, kev: { addedAt: "2099-01-02", ransomware: false } } }));
    await upsertEpss(prisma, [{ cve: "CVE-2099-0001", score: 0.9, percentile: 0.99, date: "2099-01-03" }]);
    await rescorePending(prisma, metas);

    const t = await prisma.threat.findUniqueOrThrow({ where: { id: a.threatId }, include: { identifiers: true, timeline: true } });
    expect(t.identifiers.map((i) => i.scheme).sort()).toEqual(["CVE", "GHSA", "PYSEC"]);
    expect(t.title).toBe("Demo RCE"); // KEV tiene el mejor título
    expect(t.cvss31Score).toBe(9.8);
    expect(t.isKev).toBe(true);
    expect(t.priorityBand).toBe("P1");
    expect(t.epssScore).toBe(0.9);
    expect(t.hasPatch).toBe(true);
    expect(t.confidenceLabel).toBe("confirmed");
    expect(t.sourceCount).toBe(4);
    expect(t.timeline.some((e) => e.kind === "kev_added")).toBe(true);

    // 5) búsqueda full-text por paquete
    const hits = await prisma.$queryRaw<{ id: string }[]>`SELECT id FROM threat WHERE search_vector @@ to_tsquery('simple', 'demo:*')`;
    expect(hits.map((h) => h.id)).toContain(a.threatId);
  });

  it("un reporte idéntico no se vuelve a escribir", async () => {
    const r = rep({ externalId: "CVE-2099-0002", identifiers: [{ scheme: "CVE", value: "CVE-2099-0002" }] });
    expect((await ingestReport(prisma, NVD, r)).outcome).toBe("created");
    expect((await ingestReport(prisma, NVD, r)).outcome).toBe("unchanged");
  });
});
