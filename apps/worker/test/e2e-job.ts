/**
 * Fuerza una corrida de una fuente simulada contra TEST_DATABASE_URL, por el mismo camino que el worker
 * (runSource → ingest → recálculo → evento). La usa el test e2e de tiempo real.
 *   TEST_DATABASE_URL=... pnpm --filter @threatpulse/worker job:e2e CVE-2099-7777 "Título"
 */
import type { SourceConnector } from "@threatpulse/connectors";
import type { NormalizedReport, SourceMeta } from "@threatpulse/core";
import { createPrismaClient } from "@threatpulse/db";
import { loadEnv } from "../src/env.js";
import { dbPublisher } from "../src/events.js";
import { logger } from "../src/logger.js";
import { runSource, syncSources } from "../src/runner.js";

const url = process.env.TEST_DATABASE_URL;
if (!url || !/test/i.test(new URL(url).pathname)) throw new Error("TEST_DATABASE_URL debe apuntar a una base de test");
const [cve = "CVE-2099-7777", title = "Amenaza de prueba en vivo"] = process.argv.slice(2);

const meta: SourceMeta = { id: "e2e-live", name: "Fuente de prueba", homepage: "https://example.org", kind: "api", tier: "A", baseTrust: 70, publisher: "e2e", every: "1h", rateLimit: { max: 1, perMs: 1 } };
const report: NormalizedReport = {
  externalId: cve, title, threatType: "vulnerability", publishedAt: new Date(),
  identifiers: [{ scheme: "CVE", value: cve }],
  claims: { cvss31: { score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
};
const connector = {
  meta,
  async *fetch() { yield { raw: [report] }; },
  parse: (raw: NormalizedReport[]) => ({ items: raw, rejected: [] }),
  normalize: (r: NormalizedReport) => [{ kind: "report", report: r }],
} as unknown as SourceConnector;

const prisma = createPrismaClient(url);
const env = loadEnv({ DATABASE_URL: url });
await syncSources(prisma, [connector], env);
const s = await runSource({ prisma, env, log: logger.child({}, { level: "warn" }), events: dbPublisher(prisma), metas: new Map([[meta.id, meta]]) }, connector, "e2e");
console.log(JSON.stringify(s));
await prisma.$disconnect();
