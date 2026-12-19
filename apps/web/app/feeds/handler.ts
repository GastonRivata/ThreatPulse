import { countActiveFilters, parseFilters, serializeFilters } from "@threatpulse/core";
import { apiError, apiLimit } from "@/lib/api";
import { prisma } from "@/lib/db";
import { type FeedFormat, serveFeed } from "@/lib/feeds";
import { siteUrl } from "@/lib/site";

/** /feeds/rss.xml y /feeds/atom.xml: los mismos filtros que el listado (los inválidos se ignoran). */
export async function publicFeed(request: Request, format: FeedFormat) {
  const { blocked, headers } = await apiLimit(request, "feeds");
  if (blocked) return blocked;
  const { filters } = parseFilters(new URL(request.url).searchParams);
  delete filters.page;
  const query = serializeFilters(filters);
  const title = countActiveFilters(filters) ? "ThreatPulse: amenazas filtradas" : "ThreatPulse: amenazas recientes";
  const res = await serveFeed(request, format, { filters, title, query }, siteUrl());
  for (const [k, v] of Object.entries(headers)) if (k.startsWith("X-RateLimit")) res.headers.set(k, v);
  return res;
}

/** /feeds/vista/{token}/rss.xml: feed de una vista guardada. El token es secreto y se puede regenerar. */
export async function viewFeed(request: Request, token: string, file: string) {
  const { blocked } = await apiLimit(request, "feeds");
  if (blocked) return blocked;
  const format: FeedFormat | null = file === "rss.xml" ? "rss" : file === "atom.xml" ? "atom" : null;
  if (!format || !/^[0-9a-f]{64}$/.test(token)) return apiError(404, "not_found", "No existe ese feed.");
  const view = await prisma.savedView.findUnique({ where: { feedToken: token }, select: { name: true, query: true } });
  if (!view) return apiError(404, "not_found", "No existe ese feed.");
  const { filters } = parseFilters(new URLSearchParams(view.query));
  delete filters.page;
  return serveFeed(request, format, { filters, title: `ThreatPulse: ${view.name}`, query: serializeFilters(filters), private: true }, siteUrl());
}
