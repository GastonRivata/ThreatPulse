import { HttpClient, type ConnectorOutput, type Cursor, type SourceConnector } from "@threatpulse/connectors";
import type { EpssInput, SourceMeta } from "@threatpulse/core";
import { Prisma, type PrismaClient } from "@threatpulse/db";
import { userAgent, type Env } from "./env.js";
import type { EventPublisher } from "./events.js";
import type { AppLogger } from "./logger.js";
import { ingest, rescorePending, upsertEpss } from "./pipeline.js";

export interface RunnerDeps {
  prisma: PrismaClient;
  env: Env;
  log: AppLogger;
  events: EventPublisher;
  metas: Map<string, SourceMeta>;
}

export interface RunSummary {
  sourceId: string;
  status: "success" | "partial" | "failed" | "skipped";
  fetched: number;
  created: number;
  updated: number;
  rejected: number;
  error?: string;
}

const FAILURES_BEFORE_PAUSE = 5;
const PAUSE_MS = 60 * 60 * 1000;

/** Copia los metadatos de los conectores a la tabla `source` (sin tocar cursores ni estado). */
export async function syncSources(prisma: PrismaClient, connectors: SourceConnector[], env: Env) {
  // Corridas que quedaron "en curso" porque el proceso se cortó.
  await prisma.ingestRun.updateMany({ where: { status: "running" }, data: { status: "failed", finishedAt: new Date(), error: "interrumpida: el worker se reinició" } });
  const disabled = new Set(env.SOURCES_DISABLED.split(",").map((s) => s.trim()).filter(Boolean));
  for (const { meta } of connectors) {
    const data = {
      name: meta.name,
      homepage: meta.homepage,
      termsUrl: meta.termsUrl ?? null,
      kind: meta.kind,
      tier: meta.tier,
      baseTrust: meta.baseTrust,
      every: meta.every,
    };
    await prisma.source.upsert({
      where: { id: meta.id },
      create: { id: meta.id, ...data, enabled: !disabled.has(meta.id) },
      update: { ...data, ...(disabled.has(meta.id) ? { enabled: false } : {}) },
    });
  }
}

export async function runSource(deps: RunnerDeps, connector: SourceConnector, trigger = "schedule", signal?: AbortSignal): Promise<RunSummary> {
  const { prisma, env, events, metas } = deps;
  const meta = connector.meta;
  const log = deps.log.child({ source: meta.id });
  const source = await prisma.source.findUnique({ where: { id: meta.id } });
  if (!source) throw new Error(`Fuente ${meta.id} no sincronizada`);

  const skip = async (reason: string): Promise<RunSummary> => {
    await prisma.ingestRun.create({ data: { sourceId: meta.id, status: "skipped", finishedAt: new Date(), error: reason, trigger } });
    log.info({ reason }, "corrida omitida");
    return { sourceId: meta.id, status: "skipped", fetched: 0, created: 0, updated: 0, rejected: 0, error: reason };
  };
  if (!source.enabled) return skip("fuente desactivada");
  if (source.pausedUntil && source.pausedUntil > new Date()) return skip(`pausada hasta ${source.pausedUntil.toISOString()} por fallas repetidas`);
  const key = meta.apiKeyEnv ? (env as Record<string, unknown>)[meta.apiKeyEnv] : undefined;
  if (meta.requiresKey && !key) return skip(`falta la variable ${meta.apiKeyEnv}`);

  const run = await prisma.ingestRun.create({ data: { sourceId: meta.id, trigger } });
  const started = Date.now();
  const http = new HttpClient({
    userAgent: userAgent(env),
    rateLimit: key && meta.rateLimitWithKey ? meta.rateLimitWithKey : meta.rateLimit,
    log,
    signal,
  });
  const summary: RunSummary = { sourceId: meta.id, status: "success", fetched: 0, created: 0, updated: 0, rejected: 0 };
  let httpStatus: number | undefined;
  let cursor = (source.cursor as Cursor | null) ?? null;

  try {
    const ctx = {
      http,
      cursor,
      mode: cursor ? ("incremental" as const) : ("backfill" as const),
      backfillDays: env.BACKFILL_DAYS,
      now: new Date(),
      env: env as unknown as Record<string, string | undefined>,
      log,
      signal: signal ?? new AbortController().signal,
    };
    log.info({ mode: ctx.mode }, "inicio de corrida");

    for await (const page of connector.fetch(ctx)) {
      httpStatus = page.httpStatus ?? httpStatus;
      const { items, rejected } = connector.parse(page.raw);
      summary.fetched += items.length + rejected.length;
      summary.rejected += rejected.length;
      for (const r of rejected.slice(0, 5)) log.warn({ reason: r.reason, sample: r.sample }, "ítem rechazado por validación");

      const touched = new Set<string>();
      const epssRows: EpssInput[] = [];
      for (const item of items) {
        let outputs: ConnectorOutput[];
        try {
          outputs = connector.normalize(item);
        } catch (err) {
          summary.rejected++;
          log.warn({ err: (err as Error).message }, "error al normalizar un ítem");
          continue;
        }
        for (const out of outputs) {
          if (out.kind === "epss") {
            epssRows.push(out.row);
            continue;
          }
          try {
            for (const res of await ingest(prisma, meta, out.report)) {
              if (res.outcome === "created") summary.created++;
              if (res.outcome === "updated") summary.updated++;
              if (res.outcome !== "unchanged") touched.add(res.threatId);
            }
          } catch (err) {
            summary.rejected++;
            log.warn({ externalId: out.report.externalId, err: (err as Error).message }, "error al guardar un reporte");
          }
        }
      }
      if (epssRows.length) summary.updated += await upsertEpss(prisma, epssRows);

      if (touched.size) {
        const { events: evs } = await rescorePending(prisma, metas, { ids: [...touched], limit: touched.size });
        for (const e of evs) {
          await events.publish({ type: e.kind === "kev" ? "threat.kev" : "threat.new", threatId: e.threatId, slug: e.slug, title: e.title, at: new Date().toISOString() });
        }
      }
      if (page.cursor) {
        cursor = page.cursor;
        await prisma.source.update({ where: { id: meta.id }, data: { cursor: cursor as Prisma.InputJsonValue } });
      }
      if (signal?.aborted) throw new Error("corrida cancelada");
    }

    summary.status = summary.rejected > 0 ? "partial" : "success";
    await prisma.source.update({ where: { id: meta.id }, data: { lastSuccessAt: new Date(), consecutiveFailures: 0, pausedUntil: null, lastError: null } });
  } catch (err) {
    const e = err as Error & { status?: number };
    summary.status = "failed";
    summary.error = e.message;
    httpStatus = e.status ?? httpStatus;
    const failures = source.consecutiveFailures + 1;
    await prisma.source.update({
      where: { id: meta.id },
      data: {
        lastErrorAt: new Date(),
        lastError: e.message.slice(0, 1000),
        consecutiveFailures: failures,
        pausedUntil: failures >= FAILURES_BEFORE_PAUSE ? new Date(Date.now() + PAUSE_MS) : null,
      },
    });
    log.error({ err: e.message, failures }, "la corrida falló");
  } finally {
    await prisma.ingestRun.update({
      where: { id: run.id },
      data: {
        finishedAt: new Date(),
        status: summary.status,
        httpStatus: httpStatus ?? null,
        fetched: summary.fetched,
        created: summary.created,
        updated: summary.updated,
        rejected: summary.rejected,
        error: summary.error?.slice(0, 2000) ?? null,
      },
    });
    await events.publish({ type: "source.run", sourceId: meta.id, status: summary.status, created: summary.created, updated: summary.updated, at: new Date().toISOString() });
    log.info({ ...summary, ms: Date.now() - started }, "fin de corrida");
  }
  return summary;
}
