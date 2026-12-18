/**
 * Alertas contra Postgres real (TEST_DATABASE_URL, se borra su contenido) y un webhook local.
 */
import { createHmac } from "node:crypto";
import { createServer, type Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SourceMeta } from "@threatpulse/core";
import { createPrismaClient, encryptJson, type PrismaClient } from "@threatpulse/db";
import { evaluateAlerts, sendAlerts } from "../src/alerts.js";
import { ingestReport, rescorePending } from "../src/pipeline.js";

const url = process.env.TEST_DATABASE_URL;
const OSV: SourceMeta = { id: "osv", name: "OSV", homepage: "https://x", kind: "api", tier: "A", baseTrust: 70, publisher: "osv", every: "1h", rateLimit: { max: 1, perMs: 1 } };

describe.skipIf(!url)("alertas (integración)", () => {
  let prisma: PrismaClient;
  let server: Server;
  let hookUrl = "";
  let fail = false;
  const received: { body: string; signature?: string }[] = [];
  let userId = "";
  let channelId = "";
  let watchlistId = "";
  let ruleId = "";
  let threatId = "";

  beforeAll(async () => {
    process.env.AUTH_SECRET = "s".repeat(48);
    process.env.ALERTS_ALLOW_PRIVATE_WEBHOOKS = "1";
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        received.push({ body, signature: req.headers["x-threatpulse-signature"] as string | undefined });
        res.writeHead(fail ? 500 : 204).end();
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    hookUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/hook`;

    prisma = createPrismaClient(url);
    await prisma.$executeRawUnsafe(`TRUNCATE threat, source, app_user, platform_event, worker_cursor, cwe CASCADE`);
    await prisma.source.create({ data: { id: "osv", name: "OSV", homepage: "https://x", kind: "api", tier: "A", baseTrust: 70, every: "1h" } });
    const r = await ingestReport(prisma, OSV, {
      externalId: "PYSEC-2099-1", title: "RCE en pyfixture-web", threatType: "vulnerability",
      identifiers: [{ scheme: "CVE", value: "CVE-2099-5001" }],
      claims: { cvss31: { score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
      affected: [{ ecosystem: "PyPI", packageName: "pyfixture-web", ranges: [{ type: "ECOSYSTEM", introduced: "2.0.0", fixed: "2.4.1" }], fixedVersions: ["2.4.1"] }],
    });
    threatId = r.threatId;
    await rescorePending(prisma, new Map([["osv", OSV]]));

    userId = (await prisma.user.create({ data: { email: "admin@example.org" } })).id;
    channelId = (await prisma.alertChannel.create({ data: { userId, name: "hook", kind: "webhook", label: "127.0.0.1", configEnc: encryptJson({ url: hookUrl, secret: "firma" }) } })).id;
    watchlistId = (await prisma.watchlist.create({
      data: { userId, name: "app", origin: "requirements.txt", items: { create: [
        { ecosystem: "PyPI", packageName: "pyfixture-web", version: "2.3.0" },
        { ecosystem: "PyPI", packageName: "otro", version: "1.0.0" },
      ] } },
    })).id;
    ruleId = (await prisma.alertRule.create({ data: { userId, name: "Mi app", watchlistId, channels: { create: [{ channelId }] } } })).id;
  });
  afterAll(async () => {
    await prisma?.$disconnect();
    server?.close();
  });

  it("al cargar la watchlist avisa una sola vez por amenaza, con firma HMAC", async () => {
    await prisma.platformEvent.create({ data: { type: "watchlist.updated", payload: { watchlistId } } });
    expect(await evaluateAlerts(prisma)).toMatchObject({ matches: 1 });
    // Otra carga de la misma lista no duplica.
    await prisma.platformEvent.create({ data: { type: "watchlist.updated", payload: { watchlistId } } });
    expect(await evaluateAlerts(prisma)).toMatchObject({ matches: 0 });

    expect(await sendAlerts(prisma, "https://tp.example")).toEqual({ sent: 1, failed: 0 });
    expect(received).toHaveLength(1);
    const body = JSON.parse(received[0]!.body);
    expect(body.items[0]).toMatchObject({ slug: "cve-2099-5001", url: "https://tp.example/amenaza/cve-2099-5001" });
    expect(body.items[0].why).toContain("pyfixture-web 2.3.0 está afectada; corregida en 2.4.1");
    expect(received[0]!.signature).toBe(`sha256=${createHmac("sha256", "firma").update(received[0]!.body).digest("hex")}`);
    expect(await sendAlerts(prisma, "https://tp.example")).toEqual({ sent: 0, failed: 0 });
  });

  it("una versión corregida no dispara alerta", async () => {
    await prisma.watchlistItem.updateMany({ where: { watchlistId, packageName: "pyfixture-web" }, data: { version: "2.4.1" } });
    await prisma.alertDelivery.deleteMany({});
    await prisma.platformEvent.create({ data: { type: "watchlist.updated", payload: { watchlistId } } });
    expect(await evaluateAlerts(prisma)).toMatchObject({ matches: 0 });
    await prisma.watchlistItem.updateMany({ where: { watchlistId, packageName: "pyfixture-web" }, data: { version: "2.3.0" } });
  });

  it("si el canal falla reintenta más tarde y registra el error", async () => {
    fail = true;
    await prisma.platformEvent.create({ data: { type: "rule.created", payload: { ruleId } } });
    await evaluateAlerts(prisma);
    const now = new Date();
    expect(await sendAlerts(prisma, "https://tp.example", undefined, now)).toEqual({ sent: 0, failed: 1 });
    const d = await prisma.alertDelivery.findFirstOrThrow({ where: { ruleId } });
    expect(d).toMatchObject({ status: "pending", attempts: 1, error: "HTTP 500" });
    expect(d.nextTryAt.getTime()).toBe(now.getTime() + 60_000);
    expect((await prisma.alertChannel.findUniqueOrThrow({ where: { id: channelId } })).lastError).toBe("HTTP 500");
    // Antes de la espera no reintenta.
    expect(await sendAlerts(prisma, "https://tp.example", undefined, now)).toEqual({ sent: 0, failed: 0 });
    fail = false;
    expect(await sendAlerts(prisma, "https://tp.example", undefined, new Date(now.getTime() + 61_000))).toEqual({ sent: 1, failed: 0 });
  });

  it("amenazas seguidas: avisa cuando pasan a KEV", async () => {
    const followRule = await prisma.alertRule.create({ data: { userId, name: "Seguidas", follows: true, filters: "sev=low", channels: { create: [{ channelId }] } } });
    await prisma.follow.create({ data: { userId, threatId } });
    await prisma.platformEvent.create({ data: { type: "threat.kev", payload: { threatId, slug: "cve-2099-5001", title: "x" } } });
    await evaluateAlerts(prisma);
    const reasons = (await prisma.alertDelivery.findMany({ where: { threatId }, select: { reason: true, ruleId: true } })).map((d) => `${d.ruleId === followRule.id ? "seguidas" : "app"}:${d.reason}`).sort();
    // La regla de la watchlist avisa por KEV; la de seguidas también, aunque sus filtros (sev=low) no coincidan.
    expect(reasons).toEqual(["app:kev", "app:watchlist", "seguidas:follow_kev"]);
  });
});
