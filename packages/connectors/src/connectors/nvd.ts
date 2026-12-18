import { firstSentence, normalizeCve, type AffectedInput, type ReferenceKind, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { parseEach, type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type SourceConnector } from "../types.js";

export const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const PAGE_SIZE = 2000;
const MAX_WINDOW_DAYS = 120;
const DAY = 86_400_000;

const cvssData = z.object({ vectorString: z.string(), baseScore: z.number(), baseSeverity: z.string().optional() });
const cvssMetric = z.object({ source: z.string(), type: z.string(), cvssData });

export const nvdCveSchema = z.object({
  cve: z.object({
    id: z.string(),
    sourceIdentifier: z.string().optional(),
    published: z.string(),
    lastModified: z.string(),
    vulnStatus: z.string().optional(),
    descriptions: z.array(z.object({ lang: z.string(), value: z.string() })),
    metrics: z
      .object({
        cvssMetricV31: z.array(cvssMetric).optional(),
        cvssMetricV30: z.array(cvssMetric).optional(),
        cvssMetricV40: z.array(cvssMetric).optional(),
      })
      .partial()
      .optional(),
    weaknesses: z
      .array(z.object({ source: z.string().optional(), type: z.string().optional(), description: z.array(z.object({ lang: z.string(), value: z.string() })) }))
      .optional(),
    configurations: z
      .array(
        z.object({
          nodes: z.array(
            z.object({
              operator: z.string().optional(),
              negate: z.boolean().optional(),
              cpeMatch: z
                .array(
                  z.object({
                    vulnerable: z.boolean(),
                    criteria: z.string(),
                    versionStartIncluding: z.string().optional(),
                    versionStartExcluding: z.string().optional(),
                    versionEndIncluding: z.string().optional(),
                    versionEndExcluding: z.string().optional(),
                  }),
                )
                .optional(),
            }),
          ),
        }),
      )
      .optional(),
    references: z.array(z.object({ url: z.string(), source: z.string().optional(), tags: z.array(z.string()).optional() })).optional(),
    cisaExploitAdd: z.string().optional(),
    cisaActionDue: z.string().optional(),
    cisaRequiredAction: z.string().optional(),
    cisaVulnerabilityName: z.string().optional(),
  }),
});
export type NvdItem = z.infer<typeof nvdCveSchema>;

const pageSchema = z.object({
  resultsPerPage: z.number(),
  startIndex: z.number(),
  totalResults: z.number(),
  vulnerabilities: z.array(z.unknown()),
});

/** Formato que pide NVD: 2024-01-01T00:00:00.000+00:00 */
export function nvdDate(d: Date): string {
  return d.toISOString().replace("Z", "+00:00");
}

const meta: SourceMeta = {
  id: "nvd",
  name: "NVD (NIST)",
  homepage: "https://nvd.nist.gov/",
  termsUrl: "https://nvd.nist.gov/developers/terms-of-use",
  kind: "api",
  tier: "A",
  baseTrust: 70,
  publisher: "nist",
  every: "2h",
  // Sin clave: 5 requests por ventana móvil de 30 s. Con clave: 50.
  rateLimit: { max: 5, perMs: 30_000 },
  rateLimitWithKey: { max: 50, perMs: 30_000 },
  apiKeyEnv: "NVD_API_KEY",
  attribution: "This product uses the NVD API but is not endorsed or certified by the NVD.",
};

export const nvdConnector: SourceConnector<unknown, NvdItem> = {
  meta,

  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<unknown>> {
    const apiKey = ctx.env.NVD_API_KEY?.trim();
    const headers: Record<string, string> = apiKey ? { apiKey } : {};
    const last = typeof ctx.cursor?.lastModEnd === "string" ? new Date(ctx.cursor.lastModEnd) : null;
    let start = last && ctx.mode === "incremental" ? last : new Date(ctx.now.getTime() - ctx.backfillDays * DAY);
    const end = ctx.now;

    while (start < end) {
      const windowEnd = new Date(Math.min(end.getTime(), start.getTime() + MAX_WINDOW_DAYS * DAY));
      let startIndex = 0;
      for (;;) {
        const url = `${NVD_URL}?lastModStartDate=${encodeURIComponent(nvdDate(start))}&lastModEndDate=${encodeURIComponent(nvdDate(windowEnd))}&resultsPerPage=${PAGE_SIZE}&startIndex=${startIndex}`;
        const { data, res } = await ctx.http.json<unknown>(url, { headers, maxBytes: 80 * 1024 * 1024 });
        const page = pageSchema.parse(data);
        const isLast = startIndex + page.resultsPerPage >= page.totalResults || page.vulnerabilities.length === 0;
        const windowDone = isLast && windowEnd.getTime() >= end.getTime();
        ctx.log.debug({ startIndex, total: page.totalResults }, "página NVD");
        yield { raw: data, httpStatus: res.status, cursor: isLast ? { lastModEnd: windowEnd.toISOString(), complete: windowDone } : undefined };
        if (isLast) break;
        startIndex += page.resultsPerPage;
      }
      start = windowEnd;
    }
  },

  parse(raw: unknown): ParseResult<NvdItem> {
    const page = pageSchema.safeParse(raw);
    if (!page.success) return { items: [], rejected: [{ reason: "página NVD inválida" }] };
    return parseEach(page.data.vulnerabilities, nvdCveSchema, (v) => String((v as { cve?: { id?: string } })?.cve?.id ?? ""));
  },

  normalize({ cve }: NvdItem): ConnectorOutput[] {
    const id = normalizeCve(cve.id);
    if (!id) return [];
    const desc = cve.descriptions.find((d) => d.lang === "en")?.value ?? cve.descriptions[0]?.value ?? "";
    const rejected = cve.vulnStatus === "Rejected" || /^\*\* REJECT \*\*/.test(desc);

    const pickMetric = (list?: z.infer<typeof cvssMetric>[]) =>
      list?.find((m) => m.type === "Primary") ?? list?.[0];
    const m31 = pickMetric(cve.metrics?.cvssMetricV31) ?? pickMetric(cve.metrics?.cvssMetricV30);
    const m40 = pickMetric(cve.metrics?.cvssMetricV40);

    const cwes = [
      ...new Set(
        (cve.weaknesses ?? []).flatMap((w) => w.description.map((d) => d.value)).filter((v) => /^CWE-\d+$/.test(v)),
      ),
    ];

    const references = (cve.references ?? []).slice(0, 60).map((r) => ({ url: r.url, kind: refKind(r.tags ?? []) }));
    const hasVendorAdvisory = (cve.references ?? []).some((r) => r.tags?.includes("Vendor Advisory"));
    const patchRefs = (cve.references ?? []).filter((r) => r.tags?.includes("Patch"));

    return [
      {
        kind: "report",
        report: {
          externalId: id,
          url: `https://nvd.nist.gov/vuln/detail/${id}`,
          title: rejected ? `${id} (rechazado)` : `${id}: ${firstSentence(desc, 140)}`,
          excerpt: firstSentence(desc, 400),
          description: desc,
          publishedAt: parseNvdDate(cve.published),
          modifiedAt: parseNvdDate(cve.lastModified),
          threatType: "vulnerability",
          identifiers: [{ scheme: "CVE", value: id }],
          claims: {
            rejected,
            cvss31: m31 ? { score: m31.cvssData.baseScore, vector: m31.cvssData.vectorString, by: m31.source } : undefined,
            cvss40: m40 ? { score: m40.cvssData.baseScore, vector: m40.cvssData.vectorString, by: m40.source } : undefined,
            exploited: cve.cisaExploitAdd ? true : undefined,
            publicExploit: references.some((r) => r.kind === "exploit") || undefined,
            patchAvailable: patchRefs.length > 0 || undefined,
            vendorAdvisory: hasVendorAdvisory || undefined,
            cwes,
            extra: { vulnStatus: cve.vulnStatus, sourceIdentifier: cve.sourceIdentifier },
          },
          affected: affectedFromConfigurations(cve.configurations ?? []),
          references,
          remediations: patchRefs.slice(0, 3).map((r) => ({
            kind: "upgrade" as const,
            text: "Aplicar el parche o la actualización publicada por el fabricante.",
            sourceUrl: r.url,
          })),
        },
      },
    ];
  },
};

function parseNvdDate(s: string): Date {
  // NVD devuelve fechas sin zona ("2024-01-01T12:00:00.000"), que están en UTC.
  return new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(s) ? s : `${s}Z`);
}

function refKind(tags: string[]): ReferenceKind {
  if (tags.includes("Exploit")) return "exploit";
  if (tags.includes("Patch")) return "patch";
  if (tags.includes("Vendor Advisory")) return "vendor";
  if (tags.includes("Third Party Advisory") || tags.includes("US Government Resource") || tags.includes("Mitigation")) return "advisory";
  if (tags.includes("Technical Description") || tags.includes("Press/Media Coverage")) return "writeup";
  return "other";
}

const MAX_AFFECTED = 80;

export function affectedFromConfigurations(configs: NonNullable<NvdItem["cve"]["configurations"]>): AffectedInput[] {
  const out = new Map<string, AffectedInput>();
  for (const c of configs) {
    for (const node of c.nodes) {
      if (node.negate) continue;
      for (const m of node.cpeMatch ?? []) {
        if (!m.vulnerable) continue;
        const [, , part, vendor, product, version] = m.criteria.split(":");
        if (!vendor || !product) continue;
        const key = `${vendor}:${product}`;
        const entry = out.get(key) ?? { vendor, product, cpe: `cpe:2.3:${part}:${vendor}:${product}`, ranges: [], versions: [] };
        if (m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding) {
          entry.ranges!.push({
            type: "CPE",
            introduced: m.versionStartIncluding,
            fixed: m.versionEndExcluding,
            lastAffected: m.versionEndIncluding,
            expression: [
              m.versionStartIncluding && `>= ${m.versionStartIncluding}`,
              m.versionStartExcluding && `> ${m.versionStartExcluding}`,
              m.versionEndExcluding && `< ${m.versionEndExcluding}`,
              m.versionEndIncluding && `<= ${m.versionEndIncluding}`,
            ]
              .filter(Boolean)
              .join(", "),
          });
          if (m.versionEndExcluding) entry.fixedVersions = [...new Set([...(entry.fixedVersions ?? []), m.versionEndExcluding])];
        } else if (version && version !== "*" && version !== "-") {
          if (entry.versions!.length < 50) entry.versions!.push(version);
        }
        out.set(key, entry);
      }
    }
  }
  // Algunos CVE (Log4Shell) listan cientos de productos: priorizamos los que tienen rangos de versión.
  return [...out.values()]
    .sort((a, b) => (b.ranges?.length ?? 0) - (a.ranges?.length ?? 0))
    .slice(0, MAX_AFFECTED)
    .map((a) => ({ ...a, ranges: a.ranges?.slice(0, 20) }));
}

