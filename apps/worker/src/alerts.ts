import { parseFilters } from "@threatpulse/core";
import {
  buildMessage, decryptJson, MAX_ITEMS_PER_MESSAGE, sendToChannel, threatsMatching, watchlistMatches,
  type AlertItem, type ChannelConfig, type ChannelKind, type PrismaClient, type WatchMatch,
} from "@threatpulse/db";
import type { AppLogger } from "./logger.js";

/**
 * Alertas en dos pasos:
 * 1. evaluate: lee los eventos nuevos (platform_event) y anota en alert_delivery qué amenaza cumplió qué regla,
 *    una sola vez por regla, canal, amenaza y motivo.
 * 2. send: agrupa lo pendiente por canal y regla, manda un mensaje por grupo y reintenta con espera creciente.
 */

const CURSOR = "alerts";
const BATCH = 500;
/** Esperas entre reintentos: 1 min, 5 min, 30 min, 2 h. Al quinto intento fallido queda como fallida. */
const BACKOFF_MS = [60_000, 5 * 60_000, 30 * 60_000, 2 * 3600_000];
const MAX_ATTEMPTS = 5;

type ThreatReason = "new" | "kev" | "exploit" | "patch";
const THREAT_EVENTS: Record<string, ThreatReason> = { "threat.new": "new", "threat.kev": "kev", "threat.exploit": "exploit", "threat.patch": "patch" };

interface PendingRow {
  ruleId: string;
  channelId: string;
  threatId: string;
  reason: string;
  detail?: object;
}

async function readCursor(prisma: PrismaClient): Promise<bigint> {
  const row = await prisma.workerCursor.findUnique({ where: { name: CURSOR } });
  if (row) return BigInt(row.value);
  // Primera vez: arranca con los eventos de la última hora, para no alertar sobre todo el historial.
  const first = await prisma.platformEvent.findFirst({ where: { createdAt: { gte: new Date(Date.now() - 3600_000) } }, orderBy: { id: "asc" }, select: { id: true } });
  const last = await prisma.platformEvent.findFirst({ orderBy: { id: "desc" }, select: { id: true } });
  return first ? first.id - 1n : (last?.id ?? 0n);
}

const watchDetail = (m: WatchMatch) => ({ package: m.packageName, ecosystem: m.ecosystem, version: m.version, status: m.status, fixedIn: m.fixedIn });

export async function evaluateAlerts(prisma: PrismaClient, log?: AppLogger): Promise<{ events: number; matches: number }> {
  let cursor = await readCursor(prisma);
  let events = 0;
  let matches = 0;

  for (;;) {
    const rows = await prisma.platformEvent.findMany({ where: { id: { gt: cursor } }, orderBy: { id: "asc" }, take: BATCH, select: { id: true, type: true, payload: true } });
    if (!rows.length) break;
    events += rows.length;

    const byReason = new Map<ThreatReason, Set<string>>();
    const watchlistsUpdated = new Set<string>();
    const rulesCreated = new Set<string>();
    for (const r of rows) {
      const p = (r.payload ?? {}) as Record<string, unknown>;
      const reason = THREAT_EVENTS[r.type];
      if (reason && typeof p.threatId === "string") {
        if (!byReason.has(reason)) byReason.set(reason, new Set());
        byReason.get(reason)!.add(p.threatId);
      } else if (r.type === "watchlist.updated" && typeof p.watchlistId === "string") watchlistsUpdated.add(p.watchlistId);
      else if (r.type === "rule.created" && typeof p.ruleId === "string") rulesCreated.add(p.ruleId);
    }

    const rules = await prisma.alertRule.findMany({
      where: { enabled: true, channels: { some: { channel: { enabled: true } } } },
      include: { channels: { where: { channel: { enabled: true } }, select: { channelId: true } }, watchlist: { include: { items: true } } },
    });

    const pending: PendingRow[] = [];
    for (const rule of rules) {
      const add = (threatId: string, reason: string, detail?: object) => {
        for (const c of rule.channels) pending.push({ ruleId: rule.id, channelId: c.channelId, threatId, reason, detail });
      };
      const { filters } = parseFilters(Object.fromEntries(new URLSearchParams(rule.filters)));
      const hasFilters = rule.filters.trim() !== "";
      const restrict = async (ids: string[]) => (hasFilters && ids.length ? new Set(await threatsMatching(prisma, filters, ids)) : new Set(ids));

      if (rule.watchlist) {
        const items = rule.watchlist.items;
        // Carga o cambio de la watchlist (o regla nueva): todo lo que ya la afecta.
        if (watchlistsUpdated.has(rule.watchlist.id) || rulesCreated.has(rule.id)) {
          const all = await watchlistMatches(prisma, items);
          const ok = await restrict([...new Set(all.map((m) => m.threatId))]);
          for (const m of all) if (ok.has(m.threatId)) add(m.threatId, "watchlist", watchDetail(m));
        }
        // Amenazas nuevas o que pasaron a KEV y afectan la watchlist.
        for (const reason of ["new", "kev"] as const) {
          const ids = [...(byReason.get(reason) ?? [])];
          if (!ids.length) continue;
          const found = await watchlistMatches(prisma, items, { threatIds: ids });
          const ok = await restrict([...new Set(found.map((m) => m.threatId))]);
          for (const m of found) if (ok.has(m.threatId)) add(m.threatId, reason === "new" ? "watchlist" : "kev", watchDetail(m));
        }
      } else if (hasFilters || !rule.follows) {
        for (const reason of ["new", "kev"] as const) {
          const ids = [...(byReason.get(reason) ?? [])];
          if (!ids.length) continue;
          for (const id of await threatsMatching(prisma, filters, ids)) add(id, reason);
        }
      }

      if (rule.follows) {
        for (const reason of ["kev", "exploit", "patch"] as const) {
          const ids = [...(byReason.get(reason) ?? [])];
          if (!ids.length) continue;
          const followed = await prisma.follow.findMany({ where: { userId: rule.userId, threatId: { in: ids } }, select: { threatId: true } });
          for (const f of followed) add(f.threatId, `follow_${reason}`);
        }
      }
    }

    if (pending.length) {
      const res = await prisma.alertDelivery.createMany({ data: pending.map((p) => ({ ...p, detail: p.detail ?? undefined })), skipDuplicates: true });
      matches += res.count;
    }
    cursor = rows.at(-1)!.id;
    await prisma.workerCursor.upsert({ where: { name: CURSOR }, create: { name: CURSOR, value: String(cursor) }, update: { value: String(cursor) } });
    if (rows.length < BATCH) break;
  }
  if (matches) log?.info({ events, matches }, "alertas: coincidencias nuevas");
  return { events, matches };
}

function whyText(reason: string, detail: Record<string, unknown> | null): string {
  const pkg = detail?.package ? `${detail.package}${detail.version ? ` ${detail.version}` : ""}` : "";
  switch (reason) {
    case "watchlist":
      if (detail?.status === "affected") return `Tu watchlist: ${pkg} está afectada${detail.fixedIn ? `; corregida en ${detail.fixedIn}` : ""}.`;
      return `Tu watchlist: ${pkg || "un paquete"}${detail?.version ? "" : " (sin versión fijada)"}; verificá si tu versión está afectada.`;
    case "kev": return pkg ? `Agregada a CISA KEV y afecta ${pkg}: se explota activamente.` : "Agregada a CISA KEV: se explota activamente.";
    case "new": return "Nueva amenaza que cumple tu regla.";
    case "follow_kev": return "Una amenaza que seguís fue agregada a CISA KEV.";
    case "follow_exploit": return "Una amenaza que seguís tiene ahora un exploit público.";
    case "follow_patch": return "Una amenaza que seguís tiene ahora una corrección.";
    default: return reason;
  }
}

export async function sendAlerts(prisma: PrismaClient, siteUrl: string, log?: AppLogger, now = new Date()): Promise<{ sent: number; failed: number }> {
  const due = await prisma.alertDelivery.findMany({
    where: { status: "pending", nextTryAt: { lte: now } },
    orderBy: { createdAt: "asc" },
    take: 1000,
    include: {
      rule: { select: { name: true } },
      channel: { select: { id: true, kind: true, configEnc: true, enabled: true } },
      threat: { select: { slug: true, title: true, severity: true, priorityBand: true, priorityScore: true, isKev: true, identifiers: { select: { value: true }, take: 3 } } },
    },
  });

  const groups = new Map<string, typeof due>();
  for (const d of due) {
    if (!d.channel.enabled) continue;
    const k = `${d.channelId}|${d.ruleId}`;
    groups.set(k, [...(groups.get(k) ?? []), d]);
  }

  let sent = 0;
  let failed = 0;
  for (const list of groups.values()) {
    const { channel, rule } = list[0]!;
    // Lo más urgente primero.
    list.sort((a, b) => b.threat.priorityScore - a.threat.priorityScore);
    const items: AlertItem[] = list.slice(0, MAX_ITEMS_PER_MESSAGE).map((d) => ({
      title: d.threat.title, slug: d.threat.slug, ids: d.threat.identifiers.map((i) => i.value), severity: d.threat.severity,
      priorityBand: d.threat.priorityBand, isKev: d.threat.isKev, why: whyText(d.reason, d.detail as Record<string, unknown> | null),
    }));
    const ids = list.map((d) => d.id);
    try {
      const cfg = decryptJson<ChannelConfig>(channel.configEnc);
      await sendToChannel(channel.kind as ChannelKind, cfg, buildMessage(rule.name, items, siteUrl, list.length - items.length));
      await prisma.alertDelivery.updateMany({ where: { id: { in: ids } }, data: { status: "sent", sentAt: new Date(), attempts: { increment: 1 }, error: null } });
      await prisma.alertChannel.update({ where: { id: channel.id }, data: { lastOkAt: new Date(), lastError: null } });
      sent += ids.length;
    } catch (err) {
      const message = (err as Error).message.slice(0, 500);
      const attempts = Math.max(...list.map((d) => d.attempts)) + 1;
      const giveUp = attempts >= MAX_ATTEMPTS;
      await prisma.alertDelivery.updateMany({
        where: { id: { in: ids } },
        data: { attempts, error: message, status: giveUp ? "failed" : "pending", nextTryAt: new Date(now.getTime() + (BACKOFF_MS[attempts - 1] ?? BACKOFF_MS.at(-1)!)) },
      });
      await prisma.alertChannel.update({ where: { id: channel.id }, data: { lastError: message } });
      log?.warn({ channel: channel.id, kind: channel.kind, attempts, err: message }, "alertas: no se pudo enviar");
      failed += ids.length;
    }
  }
  if (sent) log?.info({ sent }, "alertas enviadas");
  return { sent, failed };
}
