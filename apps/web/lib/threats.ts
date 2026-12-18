import "server-only";
import type { Filters } from "@threatpulse/core";
import { buildOrderBy, buildWhere, PAGE_SIZE, prefilterIds } from "@threatpulse/db";
import { prisma } from "@/lib/db";

export type { VersionMatch } from "@threatpulse/db";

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
