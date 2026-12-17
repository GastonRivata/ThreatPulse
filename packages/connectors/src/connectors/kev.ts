import { firstSentence, normalizeCve, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { parseEach, type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type SourceConnector } from "../types.js";

export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/** Espejo oficial de CISA en GitHub, se usa si el principal falla. */
export const KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";

const date = z.string().regex(/^\d{4}-\d{2}-\d{2}/);

export const kevItemSchema = z.object({
  cveID: z.string().refine((v) => normalizeCve(v) !== null, "cveID inválido"),
  vendorProject: z.string(),
  product: z.string(),
  vulnerabilityName: z.string(),
  dateAdded: date,
  shortDescription: z.string(),
  requiredAction: z.string(),
  dueDate: date.optional(),
  knownRansomwareCampaignUse: z.string().optional(),
  notes: z.string().optional(),
  cwes: z.array(z.string()).optional(),
});
export type KevItem = z.infer<typeof kevItemSchema>;

const kevCatalogSchema = z.object({
  catalogVersion: z.string(),
  dateReleased: z.string(),
  vulnerabilities: z.array(z.unknown()),
});

const meta: SourceMeta = {
  id: "cisa-kev",
  name: "CISA KEV",
  homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  termsUrl: "https://www.cisa.gov/known-exploited-vulnerabilities",
  kind: "json",
  tier: "A",
  baseTrust: 70,
  publisher: "cisa",
  every: "30m",
  rateLimit: { max: 2, perMs: 60_000 },
};

export const kevConnector: SourceConnector<unknown, KevItem> = {
  meta,

  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<unknown>> {
    const etag = typeof ctx.cursor?.etag === "string" ? ctx.cursor.etag : null;
    let res;
    try {
      res = await ctx.http.json(KEV_URL, { etag, maxBytes: 50 * 1024 * 1024 });
    } catch (err) {
      ctx.log.warn({ err: (err as Error).message }, "KEV principal falló, uso el espejo de CISA en GitHub");
      res = await ctx.http.json(KEV_MIRROR_URL, { maxBytes: 50 * 1024 * 1024 });
    }
    if (res.data === null) return;
    yield { raw: res.data, cursor: { etag: res.res.etag, catalogVersion: (res.data as { catalogVersion?: string }).catalogVersion }, httpStatus: res.res.status };
  },

  parse(raw: unknown): ParseResult<KevItem> {
    const cat = kevCatalogSchema.safeParse(raw);
    if (!cat.success) return { items: [], rejected: [{ reason: `catálogo KEV inválido: ${cat.error.issues[0]?.message}` }] };
    return parseEach(cat.data.vulnerabilities, kevItemSchema, (v) => String((v as { cveID?: unknown })?.cveID ?? ""));
  },

  normalize(v: KevItem): ConnectorOutput[] {
    const cve = normalizeCve(v.cveID)!;
    const ransomware = v.knownRansomwareCampaignUse?.toLowerCase() === "known";
    const refs = (v.notes ?? "")
      .split(/\s*;\s*|\s+/)
      .filter((u) => /^https:\/\//i.test(u))
      .slice(0, 20)
      .map((url) => ({ url, kind: "advisory" as const }));
    return [
      {
        kind: "report",
        report: {
          externalId: cve,
          url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cve}`,
          title: v.vulnerabilityName,
          excerpt: firstSentence(v.shortDescription, 400),
          description: v.shortDescription,
          publishedAt: new Date(`${v.dateAdded.slice(0, 10)}T00:00:00Z`),
          threatType: "vulnerability",
          identifiers: [{ scheme: "CVE", value: cve }],
          claims: {
            exploited: true,
            kev: {
              addedAt: v.dateAdded.slice(0, 10),
              dueDate: v.dueDate?.slice(0, 10),
              ransomware,
              requiredAction: v.requiredAction,
              vendor: v.vendorProject,
              product: v.product,
              notes: v.notes,
            },
            cwes: v.cwes?.filter((c) => /^CWE-\d+$/.test(c)),
          },
          affected: [{ vendor: v.vendorProject, product: v.product }],
          references: refs,
          remediations: [{ kind: "mitigation", text: v.requiredAction, sourceUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" }],
        },
      },
    ];
  },
};
