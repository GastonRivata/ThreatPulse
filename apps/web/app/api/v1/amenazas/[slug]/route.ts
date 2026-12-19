import { apiError, apiJson, apiLimit, apiOptions, apiThreatDetail } from "@/lib/api";
import { siteUrl } from "@/lib/site";
import { getThreat } from "@/lib/threat-detail";

export const dynamic = "force-dynamic";

/** GET /api/v1/amenazas/{id}: ficha completa. Si la amenaza se unificó con otra, redirige a la vigente. */
export async function GET(request: Request, ctx: { params: Promise<{ slug: string }> }) {
  const { blocked, headers } = await apiLimit(request);
  if (blocked) return blocked;
  const { slug } = await ctx.params;
  if (!/^[a-z0-9][a-z0-9._-]{0,150}$/i.test(slug)) return apiError(404, "not_found", "No existe esa amenaza.", headers);
  const { threat, redirectTo } = await getThreat(slug.toLowerCase());
  const site = siteUrl();
  if (redirectTo) {
    return new Response(null, { status: 301, headers: { ...headers, Location: `${site}/api/v1/amenazas/${redirectTo}` } });
  }
  if (!threat) return apiError(404, "not_found", "No existe esa amenaza.", headers);
  return apiJson({ data: apiThreatDetail(threat, site) }, headers);
}

export const OPTIONS = apiOptions;
