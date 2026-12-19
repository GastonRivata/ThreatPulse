import "server-only";
import { Redis } from "ioredis";
import { z } from "zod";
import { prisma } from "@/lib/db";
import type { LiveEvent } from "@/lib/live-types";

export type { LiveEvent, LiveThreat } from "@/lib/live-types";

/**
 * Centro de eventos en vivo, uno por proceso de la web.
 * Lee la tabla platform_event (la escribe el worker) y reparte cada evento a las conexiones SSE abiertas.
 * Sondea la base cada pocos segundos solo mientras hay alguien conectado; si hay Redis, un aviso del
 * worker dispara la lectura al instante. Una sola consulta sirve a todos los clientes.
 */

export const LIVE_CHANNEL = "threatpulse:events";
const POLL_MS = 3000;
const BATCH = 200;
/** Límite de conexiones SSE por proceso, para que no se agoten recursos. */
export const MAX_CLIENTS = 500;

const threatPayload = z.object({ threatId: z.string().uuid(), slug: z.string().max(300), title: z.string().max(500), at: z.string() });
const sourcePayload = z.object({ sourceId: z.string().max(100), status: z.string().max(20), created: z.number().int(), updated: z.number().int(), at: z.string() });

type Listener = (e: LiveEvent) => void;

interface Hub {
  listeners: Set<Listener>;
  lastId: bigint | null;
  timer: NodeJS.Timeout | null;
  polling: Promise<void> | null;
  redis: Redis | null;
}

const g = globalThis as unknown as { __tpLiveHub?: Hub };
const hub: Hub = (g.__tpLiveHub ??= { listeners: new Set(), lastId: null, timer: null, polling: null, redis: null });

/** Convierte filas de platform_event en eventos para la UI, completando los datos de cada amenaza. */
export async function toLiveEvents(rows: { id: bigint; type: string; payload: unknown }[]): Promise<LiveEvent[]> {
  const threatRows = rows.flatMap((r) => {
    if (r.type !== "threat.new" && r.type !== "threat.kev") return [];
    const p = threatPayload.safeParse(r.payload);
    return p.success ? [{ row: r, p: p.data }] : [];
  });
  const ids = [...new Set(threatRows.map((x) => x.p.threatId))];
  const threats = ids.length
    ? await prisma.threat.findMany({
        where: { id: { in: ids } },
        select: { id: true, slug: true, title: true, type: true, severity: true, priorityBand: true, priorityScore: true, confidenceLabel: true, isKev: true, firstSeenAt: true, mergedIntoId: true, isRejected: true },
      })
    : [];
  const byId = new Map(threats.map((t) => [t.id, t]));

  const out: LiveEvent[] = [];
  for (const r of rows) {
    if (r.type === "source.run") {
      const p = sourcePayload.safeParse(r.payload);
      if (p.success) out.push({ id: String(r.id), kind: "source", sourceId: p.data.sourceId, status: p.data.status, created: p.data.created, updated: p.data.updated });
      continue;
    }
    const tr = threatRows.find((x) => x.row === r);
    const t = tr && byId.get(tr.p.threatId);
    // Amenazas fusionadas o rechazadas no se anuncian.
    if (!t || t.mergedIntoId || t.isRejected) continue;
    out.push({
      id: String(r.id),
      kind: "threat",
      reason: r.type === "threat.kev" ? "kev" : "new",
      threat: { slug: t.slug, title: t.title, type: t.type, severity: t.severity, priorityBand: t.priorityBand, priorityScore: t.priorityScore, confidenceLabel: t.confidenceLabel, isKev: t.isKev, firstSeenAt: t.firstSeenAt.toISOString() },
    });
  }
  return out;
}

/** Id del último evento (0 si no hay). */
export async function latestEventId(): Promise<bigint> {
  const last = await prisma.platformEvent.findFirst({ orderBy: { id: "desc" }, select: { id: true } });
  return last?.id ?? 0n;
}

/** Eventos posteriores a un id (reconexión con Last-Event-ID). */
export async function eventsSince(afterId: bigint, limit = 100): Promise<LiveEvent[]> {
  const rows = await prisma.platformEvent.findMany({ where: { id: { gt: afterId } }, orderBy: { id: "asc" }, take: limit, select: { id: true, type: true, payload: true } });
  return toLiveEvents(rows);
}

async function poll() {
  if (hub.lastId === null) {
    const last = await prisma.platformEvent.findFirst({ orderBy: { id: "desc" }, select: { id: true } });
    hub.lastId = last?.id ?? 0n;
    return;
  }
  for (;;) {
    const after: bigint = hub.lastId ?? 0n;
    const rows: { id: bigint; type: string; payload: unknown }[] = await prisma.platformEvent.findMany({ where: { id: { gt: after } }, orderBy: { id: "asc" }, take: BATCH, select: { id: true, type: true, payload: true } });
    if (!rows.length) return;
    hub.lastId = rows.at(-1)!.id;
    for (const e of await toLiveEvents(rows)) for (const l of hub.listeners) l(e);
    if (rows.length < BATCH) return;
  }
}

function pollNow() {
  hub.polling ??= poll()
    .catch((err: Error) => console.error(JSON.stringify({ level: "warn", msg: "live: error al leer eventos", err: err.message })))
    .finally(() => {
      hub.polling = null;
    });
  return hub.polling;
}

function start() {
  if (hub.timer) return;
  void pollNow();
  hub.timer = setInterval(() => void pollNow(), POLL_MS);
  hub.timer.unref?.();
  const url = process.env.REDIS_URL;
  if (url && !hub.redis) {
    const sub = new Redis(url, { lazyConnect: true, maxRetriesPerRequest: 1, enableOfflineQueue: false, retryStrategy: (n) => Math.min(n * 1000, 30_000) });
    sub.on("error", () => undefined); // sin Redis sigue el sondeo
    sub.on("message", () => void pollNow());
    sub.connect().then(() => sub.subscribe(LIVE_CHANNEL)).catch(() => undefined);
    hub.redis = sub;
  }
}

function stop() {
  if (hub.timer) clearInterval(hub.timer);
  hub.timer = null;
  hub.redis?.disconnect();
  hub.redis = null;
  // Al volver a arrancar se toma el último id de nuevo: nadie estaba escuchando lo intermedio.
  hub.lastId = null;
}

export function clientCount() {
  return hub.listeners.size;
}

/** Suscribe una conexión. Devuelve la función para darla de baja. */
export function subscribe(listener: Listener): () => void {
  hub.listeners.add(listener);
  start();
  return () => {
    hub.listeners.delete(listener);
    if (hub.listeners.size === 0) stop();
  };
}
