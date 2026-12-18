import "server-only";
import { checkVersion, type Filters, type VersionRange } from "@threatpulse/core";
import { prisma } from "@/lib/db";
import { buildOrderBy, buildWhere, CANDIDATE_LIMIT, PAGE_SIZE } from "@/lib/query";
import { toPrefixTsQuery } from "@/lib/search";

/** Amenazas que coinciden con la búsqueda libre: texto completo, identificadores exactos e IoCs. */
export async function searchIds(q: string): Promise<string[]> {
  const tsq = toPrefixTsQuery(q);
  const exact = q.trim().toUpperCase();
  const rows = await prisma.$queryRaw<{ id: string }[]>`
    SELECT id FROM (
      SELECT t.id, ts_rank(t.search_vector, to_tsquery('simple', ${tsq ?? ""})) + 10 AS rank
        FROM threat t WHERE ${tsq !== null} AND t.search_vector @@ to_tsquery('simple', ${tsq ?? ""})
      UNION ALL
      SELECT i.threat_id, 100 FROM threat_identifier i WHERE upper(i.value) = ${exact}
      UNION ALL
      SELECT o.threat_id, 50 FROM ioc o WHERE o.threat_id IS NOT NULL AND lower(o.value) = lower(${q.trim()})
    ) m
    GROUP BY id ORDER BY max(rank) DESC LIMIT ${CANDIDATE_LIMIT}`;
  return rows.map((r) => r.id);
}

export interface VersionMatch {
  fixedIn?: string;
  approximate: boolean;
}

export async function listThreats(f: Filters) {
  let ids: string[] | undefined;
  if (f.q) ids = await searchIds(f.q);

  // Chequeo de versión: se evalúa en código con las reglas de cada ecosistema.
  let versionMatches: Map<string, VersionMatch> | undefined;
  if (f.version && f.pkg) {
    const candidates = await prisma.threat.findMany({
      where: buildWhere(f, ids),
      select: { id: true, affected: { where: { packageName: { equals: f.pkg, mode: "insensitive" } }, select: { ecosystem: true, ranges: true, fixedVersions: true } } },
      take: CANDIDATE_LIMIT,
    });
    versionMatches = new Map();
    for (const c of candidates) {
      const res = checkVersion(f.version, c.affected.map((a) => ({ ecosystem: a.ecosystem, ranges: (a.ranges as VersionRange[] | null) ?? [], fixedVersions: a.fixedVersions })));
      if (res.status === "affected") versionMatches.set(c.id, { fixedIn: res.fixedIn, approximate: res.approximate });
    }
    ids = [...versionMatches.keys()];
  }

  const where = buildWhere(f, ids);
  const page = f.page ?? 1;
  const [items, total] = await Promise.all([
    prisma.threat.findMany({
      where,
      orderBy: buildOrderBy(f.sort),
      skip: (page - 1) * PAGE_SIZE,
      take: PAGE_SIZE,
      select: {
        id: true, slug: true, type: true, title: true, severity: true, cvss31Score: true, cvss40Score: true,
        epssScore: true, epssPercentile: true, isKev: true, kevRansomware: true, hasPublicExploit: true, hasPatch: true,
        priorityBand: true, priorityScore: true, priorityExplain: true, confidenceLabel: true, confidenceScore: true,
        confidenceExplain: true, publishedAt: true, sourceCount: true, isRejected: true,
        identifiers: { select: { scheme: true, value: true } },
        affected: { select: { ecosystem: true, packageName: true, product: true, vendor: true }, take: 3 },
        reports: { select: { sourceId: true } },
      },
    }),
    prisma.threat.count({ where }),
  ]);
  return { items, total, page, pages: Math.max(1, Math.ceil(total / PAGE_SIZE)), versionMatches };
}

export type ThreatListItem = Awaited<ReturnType<typeof listThreats>>["items"][number];
