import { apiJson, apiOptions } from "@/lib/api";
import { openApiSpec } from "@/lib/openapi";
import { siteUrl } from "@/lib/site";

export const dynamic = "force-dynamic";

/** GET /api/v1/openapi.json: especificación OpenAPI 3.1 de la API pública. */
export function GET() {
  return apiJson(openApiSpec(siteUrl()), { "Cache-Control": "public, max-age=3600" });
}

export const OPTIONS = apiOptions;
