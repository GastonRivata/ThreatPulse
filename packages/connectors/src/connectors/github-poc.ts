import { extractCves, plainTitle, truncate, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { parseEach, type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type SourceConnector } from "../types.js";

/**
 * Señal temprana (nivel D): repositorios públicos de GitHub cuyo nombre menciona un CVE.
 * Solo metadatos (nombre, descripción, fechas, estrellas). Nunca se clona ni se descarga código:
 * muchos "PoC" son falsos o traen malware, por eso no cuentan como exploit público.
 */
export const pocRepoSchema = z.object({
  full_name: z.string().regex(/^[\w.-]+\/[\w.-]+$/),
  html_url: z.string().url(),
  description: z.string().nullable(),
  created_at: z.string(),
  pushed_at: z.string().nullable().optional(),
  stargazers_count: z.number().int(),
  fork: z.boolean(),
  archived: z.boolean().optional(),
}).passthrough();
export type PocRepo = z.infer<typeof pocRepoSchema>;

const meta: SourceMeta = {
  id: "github-poc",
  name: "PoCs en GitHub (sin verificar)",
  homepage: "https://github.com/search?q=CVE-&type=repositories",
  termsUrl: "https://docs.github.com/en/site-policy/github-terms/github-terms-of-service",
  kind: "api",
  tier: "D",
  baseTrust: 20,
  publisher: "github-community",
  every: "1h",
  // Search API: 10 req/min sin token, 30 con token.
  rateLimit: { max: 8, perMs: 60_000 },
  rateLimitWithKey: { max: 25, perMs: 60_000 },
  apiKeyEnv: "GITHUB_TOKEN",
};

export const githubPocConnector: SourceConnector<unknown, PocRepo> = {
  meta,
  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<unknown>> {
    const sinceIso = typeof ctx.cursor?.since === "string" ? ctx.cursor.since : new Date(ctx.now.getTime() - Math.min(ctx.backfillDays, 7) * 86_400_000).toISOString();
    const since = sinceIso.slice(0, 19) + "Z";
    const headers: Record<string, string> = { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" };
    if (ctx.env.GITHUB_TOKEN) headers.authorization = `Bearer ${ctx.env.GITHUB_TOKEN}`;
    const year = ctx.now.getUTCFullYear();
    for (const y of [year, year - 1]) {
      for (let page = 1; page <= 3; page++) {
        const q = encodeURIComponent(`CVE-${y}- in:name created:>${since} fork:false`);
        const { data, res } = await ctx.http.json(`https://api.github.com/search/repositories?q=${q}&sort=updated&order=desc&per_page=100&page=${page}`, { headers, maxBytes: 10 * 1024 * 1024 });
        const items = (data as { items?: unknown[] } | null)?.items ?? [];
        yield { raw: items, httpStatus: res.status };
        if (items.length < 100) break;
      }
    }
    yield { raw: [], cursor: { since: ctx.now.toISOString() } };
  },
  parse(raw: unknown): ParseResult<PocRepo> {
    return parseEach(Array.isArray(raw) ? raw : [], pocRepoSchema, (v) => String((v as { full_name?: unknown })?.full_name ?? ""));
  },
  normalize(r: PocRepo): ConnectorOutput[] {
    const cves = extractCves(`${r.full_name} ${r.description ?? ""}`).slice(0, 3);
    if (!cves.length || r.fork || r.archived) return [];
    return [
      {
        kind: "report",
        report: {
          externalId: r.full_name.toLowerCase(),
          url: r.html_url,
          title: plainTitle(`Repositorio que dice ser un PoC de ${cves.join(", ")}: ${r.full_name}`),
          excerpt: truncate(`Repositorio público sin verificar (${r.stargazers_count} estrellas). No lo ejecutes sin revisarlo: muchos PoC falsos traen malware.`, 300),
          publishedAt: new Date(r.created_at),
          modifiedAt: r.pushed_at ? new Date(r.pushed_at) : undefined,
          threatType: "vulnerability",
          identifiers: [{ scheme: "REF", value: `github-${r.full_name.toLowerCase()}` }],
          mentions: cves,
          attachOnly: true,
          claims: { unverifiedPoc: true, extra: { stars: r.stargazers_count } },
          references: [{ url: r.html_url, kind: "exploit" }],
        },
      },
    ];
  },
};
