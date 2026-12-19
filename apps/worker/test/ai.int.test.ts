/**
 * Resúmenes con IA contra Postgres real (TEST_DATABASE_URL, se borra su contenido) y un generador falso.
 */
import pino from "pino";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SourceMeta } from "@threatpulse/core";
import { createPrismaClient, type PrismaClient } from "@threatpulse/db";
import { type AiGenerate, type AiOutput, summarizePending } from "../src/ai.js";
import { ingestReport, rescorePending } from "../src/pipeline.js";

const url = process.env.TEST_DATABASE_URL;
const OSV: SourceMeta = { id: "osv", name: "OSV", homepage: "https://x", kind: "api", tier: "A", baseTrust: 70, publisher: "osv", every: "1h", rateLimit: { max: 1, perMs: 1 } };
const logger = pino({ level: "silent" });
const cfg = { enabled: true, model: "claude-opus-5-5", maxPerRun: 20, bands: ["P1", "P2", "P3", "P4"] };

const output: AiOutput = {
  resumen: "Una falla crítica en pyfixture-web permite ejecutar código a distancia. Ver http://evil.example.com para más.",
  pasos: [{ tipo: "upgrade", texto: "Actualizá a 2.4.1." }, { tipo: "verify", texto: "Revisá tu versión." }],
};

describe.skipIf(!url)("IA (integración)", () => {
  let prisma: PrismaClient;
  let threatId = "";
  const calls: string[] = [];
  let mode: "ok" | "refuse" | "error" = "ok";
  const fake: AiGenerate = async (_model, prompt) => {
    calls.push(prompt);
    if (mode === "error") throw new Error("caída");
    return mode === "refuse" ? { output: null, refused: true, model: "claude-opus-5-5" } : { output, refused: false, model: "claude-opus-5-5" };
  };

  beforeAll(async () => {
    prisma = createPrismaClient(url);
    await prisma.$executeRawUnsafe(`TRUNCATE threat, source, app_user, platform_event, worker_cursor, cwe CASCADE`);
    await prisma.source.create({ data: { id: "osv", name: "OSV", homepage: "https://x", kind: "api", tier: "A", baseTrust: 70, every: "1h" } });
    const r = await ingestReport(prisma, OSV, {
      externalId: "PYSEC-2099-9", title: "RCE en pyfixture-web", threatType: "vulnerability", summary: "Descripción de la fuente.",
      identifiers: [{ scheme: "CVE", value: "CVE-2099-9001" }],
      claims: { cvss31: { score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
      affected: [{ ecosystem: "PyPI", packageName: "pyfixture-web", ranges: [{ type: "ECOSYSTEM", introduced: "2.0.0", fixed: "2.4.1" }], fixedVersions: ["2.4.1"] }],
    });
    threatId = r.threatId;
    await rescorePending(prisma, new Map([["osv", OSV]]));
  });
  afterAll(() => prisma.$disconnect());

  it("sin clave no hace nada", async () => {
    expect(await summarizePending(prisma, logger, { ...cfg, enabled: false }, fake)).toEqual({ generated: 0, unchanged: 0, skipped: 0, failed: 0 });
    expect(calls).toHaveLength(0);
  });

  it("genera el resumen y los pasos, etiquetados y con URLs desactivadas", async () => {
    expect((await summarizePending(prisma, logger, cfg, fake)).generated).toBe(1);
    const t = await prisma.threat.findUniqueOrThrow({ where: { id: threatId }, include: { remediations: true } });
    expect(t.aiSummary).toContain("hxxp://evil[.]example[.]com");
    expect(t.aiModel).toBe("claude-opus-5-5");
    expect(t.aiGeneratedAt).not.toBeNull();
    const ai = t.remediations.filter((r) => r.origin === "ai").map((r) => [r.kind, r.text]);
    expect(ai).toEqual([["upgrade", "Actualizá a 2.4.1."], ["verify", "Revisá tu versión."]]);
  });

  it("no vuelve a llamar si nada cambió, y regenera si cambian los datos", async () => {
    await summarizePending(prisma, logger, cfg, fake);
    expect(calls).toHaveLength(1);
    // Un cambio que no le llega al modelo (por ejemplo, el conteo de fuentes) no gasta una llamada.
    await prisma.threat.update({ where: { id: threatId }, data: { sourceCount: { increment: 1 } } });
    expect((await summarizePending(prisma, logger, cfg, fake)).unchanged).toBe(1);
    expect(calls).toHaveLength(1);
    await prisma.threat.update({ where: { id: threatId }, data: { isKev: true } });
    expect((await summarizePending(prisma, logger, cfg, fake)).generated).toBe(1);
    expect(calls).toHaveLength(2);
    expect(calls[1]).toContain("Explotada activamente (CISA KEV): sí");
    expect(await prisma.remediation.count({ where: { threatId, origin: "ai" } })).toBe(2);
  });

  it("una negativa se registra y no se reintenta hasta que cambien los datos; un error sí", async () => {
    mode = "refuse";
    await prisma.threat.update({ where: { id: threatId }, data: { hasPublicExploit: true } });
    expect((await summarizePending(prisma, logger, cfg, fake)).skipped).toBe(1);
    expect(await summarizePending(prisma, logger, cfg, fake)).toMatchObject({ skipped: 0, generated: 0 });
    mode = "error";
    await prisma.threat.update({ where: { id: threatId }, data: { hasPatch: false } });
    expect((await summarizePending(prisma, logger, cfg, fake)).failed).toBe(1);
    mode = "ok";
    expect((await summarizePending(prisma, logger, cfg, fake)).generated).toBe(1);
  });

  it("respeta las bandas de prioridad configuradas", async () => {
    await prisma.threat.update({ where: { id: threatId }, data: { title: "cambio" } });
    const band = (await prisma.threat.findUniqueOrThrow({ where: { id: threatId } })).priorityBand;
    const others = ["P1", "P2", "P3", "P4"].filter((b) => b !== band);
    expect((await summarizePending(prisma, logger, { ...cfg, bands: others }, fake)).generated).toBe(0);
  });
});
