/**
 * Fase 3 contra Postgres real (TEST_DATABASE_URL, se borra su contenido):
 * menciones, attachOnly, correlación por IoCs, propuestas por similitud y aislamiento de fuentes caídas.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { NormalizedReport, SourceMeta } from "@threatpulse/core";
import type { SourceConnector } from "@threatpulse/connectors";
import { createPrismaClient, type PrismaClient } from "@threatpulse/db";
import { flagSimilar, ingest, rescorePending, resolveCandidate } from "../src/pipeline.js";
import { runSource, syncSources } from "../src/runner.js";
import { loadEnv } from "../src/env.js";
import { nullPublisher } from "../src/events.js";
import { logger } from "../src/logger.js";

const url = process.env.TEST_DATABASE_URL;
const TRUST = { A: 70, B: 55, C: 40, D: 20 } as const;
const meta = (id: string, publisher: string, tier: SourceMeta["tier"]): SourceMeta => ({
  id, name: id, homepage: "https://x", kind: "rss", tier, baseTrust: TRUST[tier], publisher, every: "1h", rateLimit: { max: 1, perMs: 1 },
});
const NVD = meta("nvd", "nist", "A");
const NEWS1 = meta("bleepingcomputer", "bleepingcomputer", "C");
const NEWS2 = meta("thehackernews", "thehackernews", "C");
const TALOS = meta("talos", "cisco-talos", "B");
const FOX = meta("threatfox", "abuse.ch", "B");
const EDB = meta("exploit-db", "offsec", "B");
const POC = meta("github-poc", "github-community", "D");
const ALL = [NVD, NEWS1, NEWS2, TALOS, FOX, EDB, POC];

const rep = (over: Partial<NormalizedReport>): NormalizedReport => ({ externalId: "x", title: "t", threatType: "vulnerability", identifiers: [], claims: {}, ...over });
const fakeConnector = (m: SourceMeta, reports: NormalizedReport[] | Error): SourceConnector =>
  ({
    meta: m,
    async *fetch() {
      if (reports instanceof Error) throw reports;
      yield { raw: reports };
    },
    parse: (raw: NormalizedReport[]) => ({ items: raw, rejected: [] }),
    normalize: (r: NormalizedReport) => [{ kind: "report", report: r }],
  }) as unknown as SourceConnector;

describe.skipIf(!url)("fase 3 (integración)", () => {
  let prisma: PrismaClient;
  const metas = new Map(ALL.map((m) => [m.id, m]));
  const threatOf = (cve: string) => prisma.threatIdentifier.findUniqueOrThrow({ where: { scheme_value: { scheme: "CVE", value: cve } } }).then((i) => prisma.threat.findUniqueOrThrow({ where: { id: i.threatId } }));

  beforeAll(async () => {
    prisma = createPrismaClient(url);
    await prisma.$executeRawUnsafe(`TRUNCATE threat, source, epss_score, dedup_candidate, cwe, ingest_run, platform_event CASCADE`);
    await syncSources(prisma, ALL.map((m) => fakeConnector(m, [])), loadEnv({ DATABASE_URL: url }));
  });
  afterAll(async () => prisma?.$disconnect());

  it("una noticia de medio queda colgada de su CVE y la confianza se recalcula", async () => {
    await ingest(prisma, NVD, rep({ externalId: "CVE-2099-1000", title: "CVE-2099-1000", identifiers: [{ scheme: "CVE", value: "CVE-2099-1000" }] }));
    await ingest(prisma, NVD, rep({ externalId: "CVE-2099-1001", title: "CVE-2099-1001", identifiers: [{ scheme: "CVE", value: "CVE-2099-1001" }] }));
    await rescorePending(prisma, metas);
    const before = await threatOf("CVE-2099-1000");

    // Nota que menciona dos CVE: se cuelga de cada uno sin fusionarlos.
    const news = rep({ externalId: "https://news/1", title: "Atacan Producto X", identifiers: [{ scheme: "REF", value: "bc-1" }], mentions: ["CVE-2099-1000", "CVE-2099-1001"], claims: { exploited: true } });
    const res = await ingest(prisma, NEWS1, news);
    expect(res).toHaveLength(2);
    expect(new Set(res.map((r) => r.threatId)).size).toBe(2);
    await rescorePending(prisma, metas);

    const after = await threatOf("CVE-2099-1000");
    expect(after.id).toBe(before.id);
    expect(after.mergedIntoId).toBeNull();
    expect(after.sourceCount).toBe(2);
    expect(after.confidenceScore).toBeGreaterThan(before.confidenceScore);
    const reports = await prisma.sourceReport.findMany({ where: { threatId: after.id }, select: { sourceId: true, externalId: true } });
    expect(reports).toContainEqual({ sourceId: "bleepingcomputer", externalId: "https://news/1#CVE-2099-1000" });
    // La nota no crea una amenaza propia con su REF.
    expect(await prisma.threatIdentifier.count({ where: { scheme: "REF", value: "bc-1" } })).toBe(0);

    // Un segundo medio de nivel C suma menos que una fuente fuerte (los medios cuentan como una sola).
    await ingest(prisma, NEWS2, { ...news, externalId: "https://news/2" });
    await rescorePending(prisma, metas);
    expect((await threatOf("CVE-2099-1000")).confidenceScore).toBe(after.confidenceScore);
  });

  it("Exploit-DB y PoCs de GitHub solo se cuelgan de CVEs que ya existen", async () => {
    const edb = rep({ externalId: "EDB-1", identifiers: [{ scheme: "EDB", value: "EDB-1" }], mentions: ["CVE-2099-1001", "CVE-2099-9999"], attachOnly: true, claims: { publicExploit: true } });
    expect(await ingest(prisma, EDB, edb)).toHaveLength(1);
    expect(await prisma.threatIdentifier.count({ where: { value: "CVE-2099-9999" } })).toBe(0);
    const poc = rep({ externalId: "a/b", identifiers: [{ scheme: "REF", value: "github-a/b" }], mentions: ["CVE-2099-1001"], attachOnly: true, claims: { unverifiedPoc: true } });
    await ingest(prisma, POC, poc);
    await rescorePending(prisma, metas);
    const t = await prisma.threat.findUniqueOrThrow({ where: { id: (await threatOf("CVE-2099-1001")).id }, include: { timeline: true } });
    expect(t.hasPublicExploit).toBe(true);
    expect(t.timeline.some((e) => e.kind === "poc_public")).toBe(true);
    // Sin CVE conocido, attachOnly no crea nada.
    expect(await ingest(prisma, POC, { ...poc, externalId: "c/d", mentions: ["CVE-2099-8888"] })).toEqual([]);
  });

  it("un informe sin CVE se une a la familia de malware con la que comparte IoCs", async () => {
    const fox = rep({
      externalId: "lockbit:2099-01-01", title: "LockBit: indicadores recientes", threatType: "ransomware",
      identifiers: [{ scheme: "MALWARE", value: "lockbit" }],
      iocs: [{ type: "sha256", value: "a".repeat(64) }, { type: "domain", value: "evil.example" }],
      tags: [{ kind: "family", value: "LockBit" }],
    });
    const [f] = await ingest(prisma, FOX, fox);
    const blog = rep({ externalId: "https://talos/1", title: "Nueva campaña de LockBit", threatType: "ransomware", identifiers: [{ scheme: "REF", value: "talos-1" }], iocs: [{ type: "sha256", value: "a".repeat(64) }] });
    const [b] = await ingest(prisma, TALOS, blog);
    expect(b!.threatId).toBe(f!.threatId);
    expect(b!.isNewThreat).toBe(false);
    expect(await prisma.ioc.count({ where: { threatId: f!.threatId } })).toBe(3);
    expect(await prisma.tag.findMany({ where: { threatId: f!.threatId }, select: { kind: true, value: true } })).toEqual([{ kind: "family", value: "LockBit" }]);

    // Un solo dominio compartido no alcanza para unir.
    const [weak] = await ingest(prisma, NEWS1, rep({ externalId: "https://news/3", title: "Otra cosa", threatType: "malware", identifiers: [{ scheme: "REF", value: "bc-3" }], iocs: [{ type: "domain", value: "evil.example" }] }));
    expect(weak!.threatId).not.toBe(f!.threatId);
  });

  it("notas parecidas sin CVE quedan propuestas para revisión manual, no se fusionan solas", async () => {
    const [a] = await ingest(prisma, NEWS1, rep({ externalId: "https://news/10", title: "Hostelworld data breach exposes guest bookings and contact details", threatType: "data_breach", identifiers: [{ scheme: "REF", value: "bc-10" }] }));
    const [b] = await ingest(prisma, NEWS2, rep({ externalId: "https://news/11", title: "Hostelworld data breach exposes guest bookings, contact details", threatType: "data_breach", identifiers: [{ scheme: "REF", value: "thn-11" }] }));
    expect(a!.threatId).not.toBe(b!.threatId);
    const [cand] = await prisma.dedupCandidate.findMany({ where: { threatB: b!.threatId } });
    expect(cand).toMatchObject({ threatA: a!.threatId, status: "pending" });
    expect(await flagSimilar(prisma, b!.threatId)).toBe(1); // idempotente

    await resolveCandidate(prisma, cand!.id, "merge");
    expect((await prisma.threat.findUniqueOrThrow({ where: { id: b!.threatId } })).mergedIntoId).toBe(a!.threatId);
    await expect(resolveCandidate(prisma, cand!.id, "reject")).rejects.toThrow(/ya está merged/);
  });

  it("una fuente caída no frena a las demás", async () => {
    const deps = { prisma, env: loadEnv({ DATABASE_URL: url }), log: logger.child({ test: true }, { level: "silent" }), events: nullPublisher, metas };
    const down = fakeConnector(TALOS, Object.assign(new Error("HTTP 503 en https://talos"), { status: 503 }));
    const up = fakeConnector(NEWS2, [rep({ externalId: "https://news/20", title: "Nota", identifiers: [{ scheme: "REF", value: "thn-20" }], mentions: ["CVE-2099-1000"] })]);
    const [s1, s2] = await Promise.all([runSource(deps, down, "test"), runSource(deps, up, "test")]);
    expect(s1).toMatchObject({ status: "failed", error: "HTTP 503 en https://talos" });
    expect(s2).toMatchObject({ status: "success", created: 1 });
    const talos = await prisma.source.findUniqueOrThrow({ where: { id: "talos" } });
    expect(talos.consecutiveFailures).toBe(1);
    expect(talos.lastError).toMatch(/503/);
    const runs = await prisma.ingestRun.findMany({ where: { trigger: "test" }, select: { sourceId: true, status: true, httpStatus: true } });
    expect(runs).toContainEqual({ sourceId: "talos", status: "failed", httpStatus: 503 });
  });
});
