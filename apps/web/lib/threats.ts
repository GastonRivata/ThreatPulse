import "server-only";
import type { Filters } from "@threatpulse/core";
import { buildOrderBy, buildWhere, PAGE_SIZE, prefilterIds } from "@threatpulse/db";
import { prisma } from "@/lib/db";

export type { VersionMatch } from "@threatpulse/db";

const listSelect = {
  id: true, slug: true, type: true, title: true, severity: true, cvss31Score: true, cvss40Score: true,
  epssScore: true, epssPercentile: true, isKev: true, kevRansomware: true, hasPublicExploit: true, hasPatch: true,
  priorityBand: true, priorityScore: true, priorityExplain: true, confidenceLabel: true, confidenceScore: true,
  confidenceExplain: true, publishedAt: true, sourceCount: true, isRejected: true,
  identifiers: { select: { scheme: true, value: true } },
  affected: { select: { ecosystem: true, packageName: true, product: true, vendor: true }, take: 3 },
  reports: { select: { sourceId: true } },
} as const;

export async function listThreats(f: Filters) {
  const { ids, versionMatches } = await prefilterIds(prisma, f);
  const where = buildWhere(f, ids);
  const page = f.page ?? 1;
  const [items, total] = await Promise.all([
    prisma.threat.findMany({
      where,
      orderBy: buildOrderBy(f.sort),
      skip: (page - 1) * PAGE_SIZE,
      take: PAGE_SIZE,
      select: listSelect,
    }),
    prisma.threat.count({ where }),
  ]);
  return { items, total, page, pages: Math.max(1, Math.ceil(total / PAGE_SIZE)), versionMatches };
}

export type ThreatListItem = Awaited<ReturnType<typeof listThreats>>["items"][number];

/**
 * Listado para la API y los feeds: paginación por cursor (id de la última amenaza de la página anterior),
 * con el mismo filtrado y orden que el listado. `updatedSince` sirve para sincronizar solo lo que cambió.
 */
export async function listThreatsCursor(f: Filters, opts: { limit: number; cursor?: string; updatedSince?: Date }) {
  const { ids } = await prefilterIds(prisma, f);
  const where = buildWhere(f, ids);
  const scoped = opts.updatedSince ? { AND: [where, { updatedAt: { gt: opts.updatedSince } }] } : where;
  const rows = await prisma.threat.findMany({
    where: scoped,
    orderBy: buildOrderBy(f.sort),
    take: opts.limit + 1,
    ...(opts.cursor ? { cursor: { id: opts.cursor }, skip: 1 } : {}),
    select: { ...listSelect, updatedAt: true, aiSummary: true, aiModel: true, aiGeneratedAt: true },
  });
  const hasMore = rows.length > opts.limit;
  const items = hasMore ? rows.slice(0, opts.limit) : rows;
  return { items, nextId: hasMore ? items.at(-1)!.id : null };
}
