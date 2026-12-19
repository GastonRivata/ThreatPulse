import { connectors } from "@threatpulse/connectors";
import { getPrisma } from "@threatpulse/db";
import { Queue, Worker } from "bullmq";
import { Redis } from "ioredis";
import { loadEnv } from "./env.js";
import { dbPublisher, pruneEvents, type EventPublisher } from "./events.js";
import { aiConfig, summarizePending } from "./ai.js";
import { evaluateAlerts, sendAlerts } from "./alerts.js";
import { intervalMs } from "./interval.js";
import { logger } from "./logger.js";
import { rescorePending, seedCwes } from "./pipeline.js";
import { configureProxy } from "./proxy.js";
import { runSource, syncSources, type RunnerDeps } from "./runner.js";

configureProxy();
const env = loadEnv();
const prisma = getPrisma();
const connection = new Redis(env.REDIS_URL, { maxRetriesPerRequest: null });
const publisher = new Redis(env.REDIS_URL);
const metas = new Map(connectors.map((c) => [c.meta.id, c.meta]));
const deps: RunnerDeps = { prisma, env, log: logger, events: dbPublisher(prisma, publisher), metas };

const workers: Worker[] = [];
const queues: Queue[] = [];

async function main() {
  await syncSources(prisma, connectors, env);
  await seedCwes(prisma);
  logger.info({ sources: connectors.map((c) => c.meta.id), nvdKey: Boolean(env.NVD_API_KEY), githubToken: Boolean(env.GITHUB_TOKEN) }, "worker iniciado");

  // Una cola por fuente con concurrencia 1: una fuente lenta o caída no frena a las demás
  // y nunca hay dos corridas de la misma fuente en paralelo.
  for (const connector of connectors) {
    const name = `ingest-${connector.meta.id}`;
    const queue = new Queue(name, { connection, defaultJobOptions: { removeOnComplete: 100, removeOnFail: 200, attempts: 1 } });
    queues.push(queue);
    await queue.upsertJobScheduler(`every-${connector.meta.id}`, { every: intervalMs(connector.meta.every) }, { name: "run", data: { trigger: "schedule" } });
    const worker = new Worker(
      name,
      async (job) => {
        const s = await runSource(deps, connector, String(job.data?.trigger ?? "schedule"));
        if (s.status === "failed") throw new Error(s.error ?? "falló");
        return s;
      },
      { connection, concurrency: 1, lockDuration: 10 * 60_000 },
    );
    worker.on("failed", (job, err) => logger.warn({ source: connector.meta.id, err: err.message }, "job falló"));
    workers.push(worker);
  }

  await scheduleAlerts();
  await scheduleAi();

  // Recalcula las amenazas marcadas por cambios de EPSS u otras fuentes.
  const rescoreQueue = new Queue("rescore", { connection, defaultJobOptions: { removeOnComplete: 20, removeOnFail: 50 } });
  queues.push(rescoreQueue);
  await rescoreQueue.upsertJobScheduler("every-minute", { every: 60_000 }, { name: "rescore" });
  workers.push(
    new Worker(
      "rescore",
      async () => {
        let total = 0;
        for (;;) {
          const { processed, events } = await rescorePending(prisma, metas, { limit: 500 });
          await publishRescoreEvents(deps.events, events);
          total += processed;
          if (processed === 0) break;
        }
        await pruneEvents(prisma);
        return { total };
      },
      { connection, concurrency: 1 },
    ),
  );
}

/** Amenazas que pasaron a KEV o aparecieron por un recálculo (por ejemplo, EPSS). */
async function publishRescoreEvents(events: EventPublisher, list: Awaited<ReturnType<typeof rescorePending>>["events"]) {
  for (const e of list) {
    await events.publish({ type: `threat.${e.kind}`, threatId: e.threatId, slug: e.slug, title: e.title, at: new Date().toISOString() });
  }
}

/** Alertas: cada 30 segundos evalúa los eventos nuevos y envía lo pendiente. */
async function scheduleAlerts() {
  const queue = new Queue("alerts", { connection, defaultJobOptions: { removeOnComplete: 20, removeOnFail: 50 } });
  queues.push(queue);
  await queue.upsertJobScheduler("every-30s", { every: 30_000 }, { name: "alerts" });
  workers.push(
    new Worker(
      "alerts",
      async () => {
        const evaluated = await evaluateAlerts(prisma, logger);
        const delivered = await sendAlerts(prisma, env.SITE_URL, logger);
        return { ...evaluated, ...delivered };
      },
      { connection, concurrency: 1 },
    ),
  );
}

/** Resúmenes con IA cada 10 minutos, solo si hay ANTHROPIC_API_KEY. */
async function scheduleAi() {
  const cfg = aiConfig();
  if (!cfg.enabled) {
    logger.info("IA desactivada (sin ANTHROPIC_API_KEY o con AI_ENABLED=0)");
    return;
  }
  logger.info({ model: cfg.model, maxPerRun: cfg.maxPerRun, bands: cfg.bands }, "IA activada");
  const queue = new Queue("ai", { connection, defaultJobOptions: { removeOnComplete: 20, removeOnFail: 50 } });
  queues.push(queue);
  await queue.upsertJobScheduler("every-10m", { every: 10 * 60_000 }, { name: "ai" });
  workers.push(new Worker("ai", () => summarizePending(prisma, logger, cfg), { connection, concurrency: 1, lockDuration: 15 * 60_000 }));
}

async function shutdown(signal: string) {
  logger.info({ signal }, "apagando worker");
  await Promise.allSettled(workers.map((w) => w.close()));
  await Promise.allSettled(queues.map((q) => q.close()));
  await prisma.$disconnect();
  connection.disconnect();
  publisher.disconnect();
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

main().catch((err) => {
  logger.fatal({ err }, "error al iniciar el worker");
  process.exit(1);
});
