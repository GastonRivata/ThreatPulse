import { apiJson, apiLimit, apiOptions } from "@/lib/api";
import { prisma } from "@/lib/db";

export const dynamic = "force-dynamic";

/** GET /api/v1/fuentes: fuentes configuradas, su nivel de confianza y su estado. */
export async function GET(request: Request) {
  const { blocked, headers } = await apiLimit(request);
  if (blocked) return blocked;
  const [sources, counts] = await Promise.all([
    prisma.source.findMany({ orderBy: [{ tier: "asc" }, { name: "asc" }] }),
    prisma.sourceReport.groupBy({ by: ["sourceId"], _count: { _all: true } }),
  ]);
  const count = new Map(counts.map((c) => [c.sourceId, c._count._all]));
  const status = (s: (typeof sources)[number]) =>
    !s.enabled ? "disabled" : !s.lastSuccessAt && !s.lastErrorAt ? "waiting" : s.consecutiveFailures > 0 ? "failing" : "ok";
  return apiJson(
    {
      data: sources.map((s) => ({
        id: s.id, name: s.name, homepage: s.homepage, terms_url: s.termsUrl, kind: s.kind, tier: s.tier,
        status: status(s), last_success_at: s.lastSuccessAt?.toISOString() ?? null, reports: count.get(s.id) ?? 0,
      })),
    },
    headers,
  );
}

export const OPTIONS = apiOptions;
