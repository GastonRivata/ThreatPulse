/**
 * Una pasada completa del worker, sin Redis, pensada para un cron (por ejemplo GitHub Actions):
 *   pnpm --filter @threatpulse/worker once
 * 1. corre las fuentes a las que les toca según su intervalo (varias en paralelo, cada una aislada),
 * 2. recalcula puntajes, 3. evalúa y envía alertas, 4. genera resúmenes con IA si hay clave.
 * ONCE_CONCURRENCY (4) fuentes a la vez; ONCE_BUDGET_MIN (40) minutos como máximo: pasado ese tiempo
 * no arranca fuentes nuevas y corta las que siguen, que retoman desde su cursor en la próxima pasada.
 */
import { appendFileSync } from "node:fs";
import { connectors } from "@threatpulse/connectors";
import { getPrisma } from "@threatpulse/db";
import { aiConfig, summarizePending } from "./ai.js";
import { evaluateAlerts, sendAlerts } from "./alerts.js";
import { loadEnv } from "./env.js";
import { dbPublisher, pruneEvents } from "./events.js";
import { logger } from "./logger.js";
import { rescorePending, seedCwes } from "./pipeline.js";
import { configureProxy } from "./proxy.js";
import { runSource, syncSources, type RunSummary } from "./runner.js";
import { isDue, runPool } from "./schedule.js";

configureProxy();
const env = loadEnv();
const prisma = getPrisma();
const concurrency = Math.max(1, Number(process.env.ONCE_CONCURRENCY ?? 4) || 4);
const budgetMs = Math.max(1, Number(process.env.ONCE_BUDGET_MIN ?? 40) || 40) * 60_000;
const started = Date.now();
const deadline = AbortSignal.timeout(budgetMs);
const metas = new Map(connectors.map((c) => [c.meta.id, c.meta]));
const events = dbPublisher(prisma);
const deps = { prisma, env, log: logger, events, metas };

await syncSources(prisma, connectors, env);
await seedCwes(prisma);

// Última corrida (no omitida) de cada fuente.
const last = await prisma.ingestRun.groupBy({ by: ["sourceId"], where: { status: { not: "skipped" } }, _max: { startedAt: true } });
const lastStart = new Map(last.map((r) => [r.sourceId, r._max.startedAt]));
const sources = await prisma.source.findMany({ select: { id: true, enabled: true } });
const enabled = new Set(sources.filter((s) => s.enabled).map((s) => s.id));
const now = new Date();
const due = connectors.filter((c) => enabled.has(c.meta.id) && isDue(c.meta.every, lastStart.get(c.meta.id), now));
logger.info({ due: due.map((c) => c.meta.id), concurrency, budgetMin: budgetMs / 60_000 }, "pasada: fuentes vencidas");

const results = await runPool(due, concurrency, async (c): Promise<RunSummary> => {
  if (deadline.aborted) return { sourceId: c.meta.id, status: "skipped", fetched: 0, created: 0, updated: 0, rejected: 0, error: "sin tiempo en esta pasada" };
  return runSource(deps, c, "cron", deadline);
});
const summaries = results.map((r, i) =>
  r.status === "fulfilled" ? r.value : { sourceId: due[i]!.meta.id, status: "failed" as const, fetched: 0, created: 0, updated: 0, rejected: 0, error: String((r.reason as Error)?.message ?? r.reason) },
);

let rescored = 0;
for (;;) {
  const { processed, events: evs } = await rescorePending(prisma, metas, { limit: 500 });
  for (const e of evs) await events.publish({ type: `threat.${e.kind}`, threatId: e.threatId, slug: e.slug, title: e.title, at: new Date().toISOString() });
  rescored += processed;
  if (processed === 0) break;
}
await pruneEvents(prisma);

const alerts = { ...(await evaluateAlerts(prisma, logger)), ...(await sendAlerts(prisma, env.SITE_URL, logger)) };
const cfg = aiConfig();
const ai = cfg.enabled ? await summarizePending(prisma, logger, cfg).catch((err: Error) => ({ error: err.message })) : { enabled: false };
await prisma.$disconnect();

const totals = { sources: summaries.length, failed: summaries.filter((s) => s.status === "failed").length, rescored, alerts, ai, seconds: Math.round((Date.now() - started) / 1000) };
logger.info(totals, "pasada terminada");
console.log(JSON.stringify({ ...totals, runs: summaries }));

// En GitHub Actions, una tabla en el resumen del job.
if (process.env.GITHUB_STEP_SUMMARY) {
  const rows = summaries.map((s) => `| ${s.sourceId} | ${s.status} | ${s.fetched} | ${s.created} | ${s.updated} | ${(s.error ?? "").replace(/[|\n]/g, " ").slice(0, 120)} |`);
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    [`### Pasada del worker (${totals.seconds} s)`, "", "| Fuente | Estado | Leídos | Nuevos | Actualizados | Error |", "|---|---|---|---|---|---|", ...rows, "", `Recalculadas: ${rescored}. Alertas: \`${JSON.stringify(alerts)}\`.`, ""].join("\n"),
  );
}
