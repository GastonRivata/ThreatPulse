import "server-only";
import { defang } from "@threatpulse/core";
import { hitLimits } from "@/lib/limits";
import { clientIp, type RateLimitResult } from "@/lib/rate-limit";
import { aiVisible } from "@/lib/site";
import type { ThreatDetail } from "@/lib/threat-detail";
import type { ThreatListItem } from "@/lib/threats";

import { API_RATE_LIMIT, API_RATE_WINDOW_MS } from "@/lib/api-config";

export { API_DEFAULT_LIMIT, API_MAX_LIMIT, API_RATE_LIMIT } from "@/lib/api-config";

/** API pública de solo lectura: límites y formato comunes. */

const baseHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Expose-Headers": "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After",
  "Cache-Control": "no-store",
};

/** Aplica el límite por IP. Devuelve la respuesta 429 o los headers para sumar a la respuesta. */
export async function apiLimit(request: Request, bucket = "api"): Promise<{ blocked: Response | null; headers: Record<string, string> }> {
  // Tope global por si las IPs no son confiables (sin proxy delante): 20 veces el límite por IP.
  const [perIp, global] = (await hitLimits([
    { key: `${bucket}:${clientIp(request.headers)}`, max: API_RATE_LIMIT, windowMs: API_RATE_WINDOW_MS },
    { key: `${bucket}:*`, max: API_RATE_LIMIT * 20, windowMs: API_RATE_WINDOW_MS },
  ])) as [RateLimitResult, RateLimitResult];
  const r = global.ok ? perIp : { ...global, remaining: 0 };
  const headers = {
    ...baseHeaders,
    "X-RateLimit-Limit": String(API_RATE_LIMIT),
    "X-RateLimit-Remaining": String(r.remaining),
    "X-RateLimit-Reset": String(r.retryAfterS),
  };
  if (r.ok) return { blocked: null, headers };
  return {
    blocked: apiError(429, "rate_limited", `Superaste ${API_RATE_LIMIT} pedidos por minuto. Reintentá en ${r.retryAfterS} s.`, { ...headers, "Retry-After": String(r.retryAfterS) }),
    headers,
  };
}

export function apiJson(body: unknown, headers: Record<string, string>, status = 200): Response {
  return Response.json(body, { status, headers: { ...baseHeaders, ...headers } });
}

export function apiError(status: number, code: string, message: string, headers: Record<string, string> = {}, details?: unknown): Response {
  return Response.json({ error: { code, message, ...(details ? { details } : {}) } }, { status, headers: { ...baseHeaders, ...headers } });
}

export function apiOptions(): Response {
  return new Response(null, { status: 204, headers: { ...baseHeaders, "Access-Control-Max-Age": "86400" } });
}

/** El cursor es opaco para el cliente: hoy, el id de la última amenaza de la página. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const encodeCursor = (id: string) => Buffer.from(`v1:${id}`).toString("base64url");
export function decodeCursor(c: string): string | null {
  if (c.length > 100) return null;
  const raw = Buffer.from(c, "base64url").toString("utf8");
  const id = raw.startsWith("v1:") ? raw.slice(3) : "";
  return UUID.test(id) ? id : null;
}

const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);
const day = (d: Date | null | undefined) => (d ? d.toISOString().slice(0, 10) : null);

type AiFields = { aiSummary: string | null; aiModel: string | null; aiGeneratedAt: Date | null };
const aiBlock = (t: AiFields) =>
  aiVisible() && t.aiSummary
    ? { text: t.aiSummary, model: t.aiModel, generated_at: iso(t.aiGeneratedAt), note: "Generado con IA a partir de los datos de las fuentes; puede tener errores." }
    : null;

export type ApiListThreat = ThreatListItem & AiFields & { updatedAt: Date };

export function apiThreatSummary(t: ApiListThreat, site: string) {
  return {
    id: t.slug,
    url: `${site}/amenaza/${t.slug}`,
    api_url: `${site}/api/v1/amenazas/${t.slug}`,
    identifiers: t.identifiers.map((i) => i.value),
    type: t.type,
    title: t.title,
    severity: t.severity,
    cvss: t.cvss31Score != null ? { version: "3.1", score: t.cvss31Score } : t.cvss40Score != null ? { version: "4.0", score: t.cvss40Score } : null,
    epss: t.epssScore != null ? { score: t.epssScore, percentile: t.epssPercentile } : null,
    kev: t.isKev,
    ransomware: t.kevRansomware,
    public_exploit: t.hasPublicExploit,
    patch_available: t.hasPatch,
    rejected: t.isRejected,
    priority: { band: t.priorityBand, score: t.priorityScore },
    confidence: { label: t.confidenceLabel, score: t.confidenceScore },
    affected: t.affected.map((a) => ({ ecosystem: a.ecosystem, package: a.packageName, vendor: a.vendor, product: a.product })),
    sources: [...new Set(t.reports.map((r) => r.sourceId))],
    published_at: iso(t.publishedAt),
    updated_at: iso(t.updatedAt),
    ai_summary: aiBlock(t),
  };
}

/** Ficha completa. Los IoCs van desactivados en `value_defanged` y sin tocar en `value` (para herramientas). */
export function apiThreatDetail(t: ThreatDetail, site: string) {
  return {
    id: t.slug,
    url: `${site}/amenaza/${t.slug}`,
    identifiers: t.identifiers,
    type: t.type,
    title: t.title,
    description: t.summaryTechnical,
    severity: t.severity,
    cvss31: t.cvss31Score != null ? { score: t.cvss31Score, vector: t.cvss31Vector } : null,
    cvss40: t.cvss40Score != null ? { score: t.cvss40Score, vector: t.cvss40Vector } : null,
    epss: t.epssScore != null ? { score: t.epssScore, percentile: t.epssPercentile, date: day(t.epssDate) } : null,
    kev: t.isKev ? { date_added: day(t.kevAddedAt), due_date: day(t.kevDueDate), ransomware: t.kevRansomware, required_action: t.kevRequiredAction } : null,
    public_exploit: t.hasPublicExploit,
    patch_available: t.hasPatch,
    rejected: t.isRejected,
    priority: { band: t.priorityBand, score: t.priorityScore, explain: t.priorityExplain },
    confidence: { label: t.confidenceLabel, score: t.confidenceScore, explain: t.confidenceExplain },
    published_at: iso(t.publishedAt),
    modified_at: iso(t.modifiedAt),
    first_seen_at: iso(t.firstSeenAt),
    updated_at: iso(t.updatedAt),
    cwes: t.cwes.map((c) => ({ id: c.cwe.id, name: c.cwe.name })),
    attack: t.techniques.map((x) => ({ id: x.technique.id, name: x.technique.name, tactic: x.technique.tactic })),
    affected: t.affected.map((a) => ({
      ecosystem: a.ecosystem, package: a.packageName, purl: a.purl, vendor: a.vendor, product: a.product, cpe: a.cpe,
      ranges: a.ranges ?? [], fixed_versions: a.fixedVersions, source: a.sourceId,
    })),
    remediations: t.remediations
      .filter((r) => r.origin !== "ai" || aiVisible())
      .map((r) => ({ kind: r.kind, text: r.text, fixed_version: r.fixedVersion, origin: r.origin, source: r.sourceId })),
    references: t.references.map((r) => ({ url: r.url, kind: r.kind, source: r.sourceId })),
    iocs: t.iocs.map((i) => ({
      type: i.type, value_defanged: defang(i.value, i.type), value: i.value, source: i.sourceId,
      first_seen: iso(i.firstSeen), last_seen: iso(i.lastSeen), confidence: i.confidence,
    })),
    sources: t.reports.map((r) => ({ source: r.sourceId, name: r.source.name, tier: r.source.tier, external_id: r.externalId, url: r.url, title: r.title, published_at: iso(r.publishedAt) })),
    ai_summary: aiBlock(t),
  };
}
