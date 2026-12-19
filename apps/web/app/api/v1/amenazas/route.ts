import { filtersSchema, parseFilters } from "@threatpulse/core";
import { API_DEFAULT_LIMIT, API_MAX_LIMIT, apiError, apiJson, apiLimit, apiOptions, apiThreatSummary, decodeCursor, encodeCursor } from "@/lib/api";
import { siteUrl } from "@/lib/site";
import { listThreatsCursor } from "@/lib/threats";

export const dynamic = "force-dynamic";

const PAGING = new Set(["limit", "cursor", "updated_since"]);
const FILTER_KEYS = new Set(Object.keys(filtersSchema.shape).filter((k) => k !== "page"));

/** GET /api/v1/amenazas: listado con los mismos filtros que la web y paginación por cursor. */
export async function GET(request: Request) {
  const { blocked, headers } = await apiLimit(request);
  if (blocked) return blocked;
  const params = new URL(request.url).searchParams;

  const unknown = [...new Set(params.keys())].filter((k) => !PAGING.has(k) && !FILTER_KEYS.has(k));
  const { filters, invalid } = parseFilters(params);
  delete filters.page;
  const limitRaw = params.get("limit");
  const limit = limitRaw == null ? API_DEFAULT_LIMIT : Number(limitRaw);
  if (!Number.isInteger(limit) || limit < 1 || limit > API_MAX_LIMIT) invalid.push("limit");
  const cursorRaw = params.get("cursor");
  const cursor = cursorRaw ? decodeCursor(cursorRaw) : undefined;
  if (cursorRaw && !cursor) invalid.push("cursor");
  const sinceRaw = params.get("updated_since");
  const since = sinceRaw ? new Date(sinceRaw) : undefined;
  if (sinceRaw && (!/^\d{4}-\d{2}-\d{2}(T[\d:.]+(Z|[+-]\d{2}:\d{2})?)?$/.test(sinceRaw) || Number.isNaN(since!.getTime()))) invalid.push("updated_since");
  if (unknown.length || invalid.length) {
    return apiError(400, "invalid_params", "Hay parámetros inválidos o desconocidos.", headers, { invalid, unknown });
  }

  const site = siteUrl();
  const { items, nextId } = await listThreatsCursor(filters, { limit, cursor: cursor ?? undefined, updatedSince: since });
  const next = nextId ? encodeCursor(nextId) : null;
  const nextUrl = next ? new URL(request.url) : null;
  if (nextUrl) nextUrl.searchParams.set("cursor", next!);
  return apiJson(
    {
      data: items.map((t) => apiThreatSummary(t, site)),
      pagination: { limit, next_cursor: next, has_more: next !== null, next_url: nextUrl ? `${site}${nextUrl.pathname}${nextUrl.search}` : null },
    },
    headers,
  );
}

export const OPTIONS = apiOptions;
