import { cvss3BaseScore, fromGhsaEcosystem, identifierFromId, markdownToPlain, normalizeCve, severityFromText, toPlainText, firstSentence, type AffectedInput, type Identifier, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { parseEach, type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type SourceConnector } from "../types.js";

export const GHSA_URL = "https://api.github.com/advisories";
const TYPES = ["reviewed", "malware"] as const;

const cvssEntry = z.object({ vector_string: z.string().nullable(), score: z.number().nullable() }).nullable().optional();

export const ghsaSchema = z.object({
  ghsa_id: z.string(),
  cve_id: z.string().nullable(),
  html_url: z.string(),
  summary: z.string(),
  description: z.string().nullable(),
  type: z.string(),
  severity: z.string().nullable(),
  source_code_location: z.string().nullable().optional(),
  identifiers: z.array(z.object({ type: z.string(), value: z.string() })),
  references: z.array(z.string()).nullable(),
  published_at: z.string(),
  updated_at: z.string(),
  github_reviewed_at: z.string().nullable().optional(),
  withdrawn_at: z.string().nullable(),
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string().nullable() }).nullable(),
        vulnerable_version_range: z.string().nullable(),
        first_patched_version: z.union([z.string(), z.object({ identifier: z.string() })]).nullable(),
        vulnerable_functions: z.array(z.string()).optional(),
      }),
    )
    .nullable(),
  cvss_severities: z.object({ cvss_v3: cvssEntry, cvss_v4: cvssEntry }).nullable().optional(),
  cvss: cvssEntry,
  cwes: z.array(z.object({ cwe_id: z.string(), name: z.string() })).nullable(),
});
export type GhsaItem = z.infer<typeof ghsaSchema>;

/** Link: <https://api.github.com/advisories?after=XYZ>; rel="next" */
export function nextLink(header: string | null): string | null {
  if (!header) return null;
  for (const part of header.split(",")) {
    const m = /<([^>]+)>;\s*rel="next"/.exec(part.trim());
    if (m?.[1]) return m[1];
  }
  return null;
}

const meta: SourceMeta = {
  id: "ghsa",
  name: "GitHub Advisory Database",
  homepage: "https://github.com/advisories",
  termsUrl: "https://docs.github.com/en/site-policy/github-terms/github-terms-of-service",
  kind: "api",
  tier: "A",
  baseTrust: 70,
  publisher: "github",
  every: "15m",
  // Sin token: 60 requests por hora. Con GITHUB_TOKEN: 5.000.
  rateLimit: { max: 55, perMs: 3_600_000 },
  rateLimitWithKey: { max: 4500, perMs: 3_600_000 },
  apiKeyEnv: "GITHUB_TOKEN",
};

export const ghsaConnector: SourceConnector<unknown[], GhsaItem> = {
  meta,

  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<unknown[]>> {
    const token = ctx.env.GITHUB_TOKEN?.trim();
    const headers: Record<string, string> = {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    };
    const cursor = { ...(ctx.cursor ?? {}) } as Record<string, string>;
    // La sintaxis de fechas de búsqueda de GitHub no acepta milisegundos: con ellos responde 422.
    const backfillFrom = new Date(ctx.now.getTime() - ctx.backfillDays * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");

    for (const type of TYPES) {
      const since = ctx.mode === "incremental" && cursor[type] ? cursor[type]! : backfillFrom;
      let url: string | null = `${GHSA_URL}?type=${type}&per_page=100&sort=updated&direction=asc&modified=${encodeURIComponent(`>=${since}`)}`;
      let newest = since;
      while (url) {
        const { data, res } = await ctx.http.json<unknown[]>(url, { headers });
        const list = Array.isArray(data) ? data : [];
        for (const a of list) {
          const u = (a as { updated_at?: string }).updated_at;
          if (u && u > newest) newest = u;
        }
        url = nextLink(res.headers.get("link"));
        yield { raw: list, httpStatus: res.status, cursor: url ? undefined : { ...cursor, [type]: newest } };
        cursor[type] = url ? (cursor[type] ?? since) : newest;
      }
    }
  },

  parse(raw: unknown[]): ParseResult<GhsaItem> {
    return parseEach(raw, ghsaSchema, (v) => String((v as { ghsa_id?: string })?.ghsa_id ?? ""));
  },

  normalize(a: GhsaItem): ConnectorOutput[] {
    const ids: Identifier[] = [];
    const cve = a.cve_id ? normalizeCve(a.cve_id) : null;
    if (cve) ids.push({ scheme: "CVE", value: cve });
    ids.push({ scheme: "GHSA", value: a.ghsa_id });
    for (const i of a.identifiers) {
      const id = identifierFromId(i.value);
      if (id && !ids.some((x) => x.scheme === id.scheme && x.value === id.value)) ids.push(id);
    }

    const v3 = a.cvss_severities?.cvss_v3 ?? a.cvss;
    const v4 = a.cvss_severities?.cvss_v4;
    const v3score = v3?.vector_string ? (v3.score || cvss3BaseScore(v3.vector_string)) : null;

    const affected: AffectedInput[] = (a.vulnerabilities ?? [])
      .filter((v) => v.package?.name)
      .slice(0, 50)
      .map((v) => {
        const fixed = typeof v.first_patched_version === "string" ? v.first_patched_version : v.first_patched_version?.identifier;
        const eco = fromGhsaEcosystem(v.package!.ecosystem) ?? v.package!.ecosystem;
        return {
          ecosystem: eco,
          packageName: v.package!.name!,
          ranges: v.vulnerable_version_range ? [{ type: "ECOSYSTEM" as const, expression: v.vulnerable_version_range, fixed: fixed ?? undefined }] : [],
          fixedVersions: fixed ? [fixed] : [],
        };
      });

    // La descripción de GHSA es Markdown: se guarda tal cual (sin HTML) y la UI la renderiza sin HTML crudo.
    const desc = toPlainText(a.description);
    const plain = markdownToPlain(a.description);
    const malware = a.type === "malware";
    return [
      {
        kind: "report",
        report: {
          externalId: a.ghsa_id,
          url: a.html_url,
          title: a.summary,
          excerpt: firstSentence(plain.replace(/^Summary\s*/i, "") || a.summary, 400),
          description: desc || undefined,
          publishedAt: new Date(a.published_at),
          modifiedAt: new Date(a.updated_at),
          threatType: malware ? "malware" : "vulnerability",
          identifiers: ids,
          claims: {
            severity: severityFromText(a.severity),
            cvss31: v3?.vector_string && v3score != null && v3score > 0 ? { score: v3score, vector: v3.vector_string, by: "GitHub" } : undefined,
            cvss40: v4?.vector_string && v4.score ? { score: v4.score, vector: v4.vector_string, by: "GitHub" } : undefined,
            rejected: a.withdrawn_at ? true : undefined,
            patchAvailable: affected.some((x) => x.fixedVersions?.length) || undefined,
            vendorAdvisory: a.type === "reviewed" || undefined,
            cwes: (a.cwes ?? []).map((c) => c.cwe_id).filter((c) => /^CWE-\d+$/.test(c)),
            extra: { ghsaType: a.type, sourceCodeLocation: a.source_code_location ?? undefined },
          },
          affected,
          references: (a.references ?? []).slice(0, 40).map((url) => ({ url, kind: /\/commit\/|\/pull\/|\/releases\/tag\//.test(url) ? ("patch" as const) : ("other" as const) })),
          remediations: malware
            ? affected.map((x) => ({
                kind: "mitigation" as const,
                text: `Desinstalar ${x.packageName} (${x.ecosystem}), revisar los equipos donde se instaló y rotar las credenciales que pudieron quedar expuestas.`,
                sourceUrl: a.html_url,
              }))
            : affected
            .filter((x) => x.fixedVersions?.length)
            .map((x) => ({
              kind: "upgrade" as const,
              text: `Actualizar ${x.packageName} (${x.ecosystem}) a la versión ${x.fixedVersions![0]} o superior.`,
              fixedVersion: x.fixedVersions![0],
              sourceUrl: a.html_url,
            })),
        },
      },
    ];
  },
};
