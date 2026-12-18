import "server-only";
import { cache } from "react";
import { prisma } from "@/lib/db";
import type { LiveThreat } from "@/lib/live-types";

export const RANGES = { "24h": 1, "7d": 7, "30d": 30 } as const;
export type Range = keyof typeof RANGES;
export const parseRange = (v: unknown): Range => (typeof v === "string" && v in RANGES ? (v as Range) : "7d");

export interface Bucket {
  key: string;
  count: number;
}

export interface DashboardData {
  since: Date;
  newIn24h: number;
  newIn7d: number;
  kevRecent: number;
  p1InRange: number;
  byType: Bucket[];
  bySeverity: Bucket[];
  byEcosystem: Bucket[];
  topEpss: { slug: string; title: string; epssScore: number; epssPercentile: number | null; isKev: boolean; severity: string }[];
  latest: LiveThreat[];
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "none", "unknown"];
const ECO_LIMIT = 8;

/** Datos del panel. "Nuevas" cuenta por fecha de publicación, igual que el filtro del listado. */
export const getDashboard = cache(async (range: Range, now = new Date()): Promise<DashboardData> => {
  const since = new Date(now.getTime() - RANGES[range] * 86_400_000);
  const d1 = new Date(now.getTime() - 86_400_000);
  const d7 = new Date(now.getTime() - 7 * 86_400_000);
  const live = { mergedIntoId: null, isRejected: false } as const;

  const [newIn24h, newIn7d, kevRecent, p1InRange, byType, bySeverity, byEcosystem, topEpss, latest] = await Promise.all([
    prisma.threat.count({ where: { ...live, publishedAt: { gte: d1 } } }),
    prisma.threat.count({ where: { ...live, publishedAt: { gte: d7 } } }),
    // kev_added_at es una fecha (sin hora): "últimas 24 h" = hoy o ayer en UTC.
    prisma.threat.count({ where: { ...live, kevAddedAt: { gte: new Date(d1.toISOString().slice(0, 10)) } } }),
    prisma.threat.count({ where: { ...live, publishedAt: { gte: since }, priorityBand: "P1" } }),
    prisma.threat.groupBy({ by: ["type"], where: { ...live, publishedAt: { gte: since } }, _count: { _all: true } }),
    prisma.threat.groupBy({ by: ["severity"], where: { ...live, publishedAt: { gte: since } }, _count: { _all: true } }),
    prisma.$queryRaw<{ ecosystem: string; n: bigint }[]>`
      SELECT a.ecosystem, count(DISTINCT a.threat_id) AS n
      FROM affected_product a JOIN threat t ON t.id = a.threat_id
      WHERE a.ecosystem IS NOT NULL AND t.merged_into_id IS NULL AND NOT t.is_rejected AND t.published_at >= ${since}
      GROUP BY a.ecosystem ORDER BY n DESC, a.ecosystem`,
    prisma.threat.findMany({
      where: { ...live, publishedAt: { gte: since }, epssScore: { not: null } },
      orderBy: [{ epssScore: "desc" }, { publishedAt: "desc" }],
      take: 10,
      select: { slug: true, title: true, epssScore: true, epssPercentile: true, isKev: true, severity: true },
    }),
    prisma.threat.findMany({
      where: live,
      orderBy: { firstSeenAt: "desc" },
      take: 12,
      select: { slug: true, title: true, type: true, severity: true, priorityBand: true, priorityScore: true, confidenceLabel: true, isKev: true, firstSeenAt: true },
    }),
  ]);

  const eco: Bucket[] = byEcosystem.map((r) => ({ key: r.ecosystem, count: Number(r.n) }));
  const ecoTop = eco.slice(0, ECO_LIMIT);
  const ecoRest = eco.slice(ECO_LIMIT).reduce((a, b) => a + b.count, 0);

  return {
    since,
    newIn24h,
    newIn7d,
    kevRecent,
    p1InRange,
    byType: byType.map((r) => ({ key: r.type, count: r._count._all })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)),
    bySeverity: SEVERITY_ORDER.map((key) => ({ key, count: bySeverity.find((r) => r.severity === key)?._count._all ?? 0 })).filter((b) => b.count > 0),
    byEcosystem: ecoRest ? [...ecoTop, { key: "_other", count: ecoRest }] : ecoTop,
    topEpss: topEpss.map((t) => ({ ...t, epssScore: t.epssScore ?? 0 })),
    latest: latest.map((t) => ({ ...t, firstSeenAt: t.firstSeenAt.toISOString() })),
  };
});
