/**
 * Datos de prueba para los tests de punta a punta (Playwright).
 * Borra y carga la base de TEST_DATABASE_URL. Nunca apuntar a la base real.
 *   TEST_DATABASE_URL=... pnpm --filter @threatpulse/worker seed:e2e
 */
import type { NormalizedReport, SourceMeta } from "@threatpulse/core";
import { createPrismaClient } from "@threatpulse/db";
import { ingestReport, rescorePending, seedCwes, upsertEpss } from "../src/pipeline.js";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("Falta TEST_DATABASE_URL");
if (!/test/i.test(new URL(url).pathname)) throw new Error("TEST_DATABASE_URL debe apuntar a una base de test (su nombre tiene que incluir 'test')");

const meta = (id: string, name: string, publisher: string, tier: SourceMeta["tier"]): SourceMeta => ({
  id, name, homepage: "https://example.org", kind: "api", tier, baseTrust: 70, publisher, every: "1h", rateLimit: { max: 1, perMs: 1 },
});
const NVD = meta("nvd", "NVD", "nist", "A");
const GHSA = meta("ghsa", "GitHub Advisory Database", "github", "A");
const KEV = meta("cisa-kev", "CISA KEV", "cisa", "A");
const metas = new Map([NVD, GHSA, KEV].map((m) => [m.id, m]));

const V = (s: string) => `CVSS:3.1/${s}`;
const CRIT = V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
const MED = V("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N");

interface Case {
  cve: string;
  ghsa: string;
  title: string;
  eco: string;
  pkg: string;
  score: number;
  vector: string;
  kev?: boolean;
  exploit?: boolean;
  fixed: string;
  introduced?: string;
  cwe?: string;
}

/** Solo "match-*" cumplen Python + PyPI + explotada + CVSS ≥ 7. */
const CASES: Case[] = [
  { cve: "CVE-2099-1001", ghsa: "GHSA-e2e1-0001-aaaa", title: "match-kev: RCE en pyfixture-web", eco: "PyPI", pkg: "pyfixture-web", score: 9.8, vector: CRIT, kev: true, fixed: "2.4.1", introduced: "2.0.0", cwe: "CWE-94" },
  { cve: "CVE-2099-1002", ghsa: "GHSA-e2e1-0002-aaaa", title: "match-exploit: SQLi en pyfixture-orm", eco: "PyPI", pkg: "pyfixture-orm", score: 7.5, vector: CRIT, exploit: true, fixed: "1.0.5", cwe: "CWE-89" },
  { cve: "CVE-2099-1003", ghsa: "GHSA-e2e1-0003-aaaa", title: "nomatch-noexploit: falla en pyfixture-cli", eco: "PyPI", pkg: "pyfixture-cli", score: 9.1, vector: CRIT, fixed: "3.1.0" },
  { cve: "CVE-2099-1004", ghsa: "GHSA-e2e1-0004-aaaa", title: "nomatch-lowcvss: falla en pyfixture-utils", eco: "PyPI", pkg: "pyfixture-utils", score: 5.3, vector: MED, kev: true, fixed: "0.9.2" },
  { cve: "CVE-2099-1005", ghsa: "GHSA-e2e1-0005-aaaa", title: "nomatch-npm: RCE en jsfixture", eco: "npm", pkg: "jsfixture", score: 9.8, vector: CRIT, kev: true, fixed: "4.0.1" },
  { cve: "CVE-2099-1006", ghsa: "GHSA-e2e1-0006-aaaa", title: "<img src=x onerror=alert(1)> XSS en el título", eco: "npm", pkg: "jsfixture-xss", score: 6.1, vector: MED, fixed: "1.0.1", cwe: "CWE-79" },
];

const prisma = createPrismaClient(url);
await prisma.$executeRawUnsafe(`TRUNCATE threat, source, epss_score, dedup_candidate, cwe, platform_event, ingest_run, app_user, worker_cursor CASCADE`);
for (const m of metas.values()) {
  await prisma.source.create({ data: { id: m.id, name: m.name, homepage: m.homepage, kind: m.kind, tier: m.tier, baseTrust: m.baseTrust, every: m.every, lastSuccessAt: new Date() } });
}
await seedCwes(prisma);

const rep = (over: Partial<NormalizedReport>): NormalizedReport => ({ externalId: "x", title: "t", threatType: "vulnerability", identifiers: [], claims: {}, ...over });

for (const c of CASES) {
  await ingestReport(prisma, GHSA, rep({
    externalId: c.ghsa, title: c.title, url: `https://github.com/advisories/${c.ghsa}`,
    description: `Descripción de prueba para ${c.pkg}. <script>alert("xss")</script>`,
    identifiers: [{ scheme: "GHSA", value: c.ghsa }, { scheme: "CVE", value: c.cve }],
    publishedAt: new Date("2099-01-01T00:00:00Z"),
    affected: [{ ecosystem: c.eco, packageName: c.pkg, ranges: [{ type: "ECOSYSTEM", introduced: c.introduced ?? "0", fixed: c.fixed }], fixedVersions: [c.fixed] }],
    references: [{ url: `https://github.com/advisories/${c.ghsa}`, kind: "advisory" }, { url: "javascript:alert(1)", kind: "other" }],
    claims: { cvss31: { score: c.score, vector: c.vector }, vendorAdvisory: true, publicExploit: c.exploit, patchAvailable: true, cwes: c.cwe ? [c.cwe] : undefined },
  }));
  await ingestReport(prisma, NVD, rep({
    externalId: c.cve, title: `${c.cve}: ${c.title}`, url: `https://nvd.nist.gov/vuln/detail/${c.cve}`,
    identifiers: [{ scheme: "CVE", value: c.cve }], publishedAt: new Date("2099-01-01T00:00:00Z"),
    claims: { cvss31: { score: c.score, vector: c.vector }, cwes: c.cwe ? [c.cwe] : undefined },
  }));
  if (c.kev) {
    await ingestReport(prisma, KEV, rep({
      externalId: c.cve, title: c.title, identifiers: [{ scheme: "CVE", value: c.cve }],
      claims: { exploited: true, kev: { addedAt: "2099-01-05", dueDate: "2099-01-26", ransomware: false, requiredAction: "Apply mitigations per vendor instructions." } },
    }));
  }
}
await upsertEpss(prisma, CASES.map((c, i) => ({ cve: c.cve, score: 0.1 + i * 0.1, percentile: 0.5 + i * 0.08, date: "2099-01-06" })));
for (;;) {
  const { processed } = await rescorePending(prisma, metas, { limit: 500 });
  if (processed === 0) break;
}

// IoCs de ejemplo (la ingesta de IoCs llega con las fuentes de la fase 3).
const t1 = await prisma.threatIdentifier.findUniqueOrThrow({ where: { scheme_value: { scheme: "CVE", value: "CVE-2099-1001" } } });
await prisma.ioc.createMany({
  data: [
    { threatId: t1.threatId, sourceId: "cisa-kev", type: "url", value: "http://malicioso.example.com/payload" },
    { threatId: t1.threatId, sourceId: "cisa-kev", type: "domain", value: "c2.example.net" },
    { threatId: t1.threatId, sourceId: "cisa-kev", type: "ipv4", value: "203.0.113.7" },
    { threatId: t1.threatId, sourceId: "cisa-kev", type: "sha256", value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
  ],
});
console.log(`e2e: ${CASES.length} amenazas cargadas`);
await prisma.$disconnect();
