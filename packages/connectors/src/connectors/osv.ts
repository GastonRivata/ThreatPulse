import { cvss3BaseScore, firstSentence, identifierFromId, normalizeEcosystem, severityFromText, toPlainText, type AffectedInput, type Identifier, type ReferenceKind, type SourceMeta, type VersionRange } from "@threatpulse/core";
import { z } from "zod";
import { mapLimit } from "../http.js";
import { parseEach, type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type SourceConnector } from "../types.js";

export const OSV_BUCKET = "https://storage.googleapis.com/osv-vulnerabilities";
/** Ecosistemas de paquetes de la fase 1 (las distros Linux llegan en la fase 3). */
export const OSV_ECOSYSTEMS = ["npm", "PyPI", "Maven", "NuGet", "Go", "crates.io", "RubyGems", "Packagist", "Pub", "Hex", "SwiftURL", "GitHub Actions"];
/** GHSA ya llega por su propio conector; MAL (paquetes maliciosos de OpenSSF) se habilita con OSV_INCLUDE_MAL=true. */
const SKIP_PREFIXES = ["GHSA-"];
const PAGE = 50;
const MAX_PER_ECOSYSTEM = 1500;

const event = z.object({ introduced: z.string().optional(), fixed: z.string().optional(), last_affected: z.string().optional(), limit: z.string().optional() }).loose();

export const osvSchema = z.object({
  id: z.string(),
  modified: z.string(),
  published: z.string().optional(),
  withdrawn: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  related: z.array(z.string()).optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  severity: z.array(z.object({ type: z.string(), score: z.string() })).optional(),
  affected: z
    .array(
      z
        .object({
          package: z.object({ ecosystem: z.string(), name: z.string(), purl: z.string().optional() }).optional(),
          ranges: z.array(z.object({ type: z.string(), events: z.array(event) }).loose()).optional(),
          versions: z.array(z.string()).optional(),
        })
        .loose(),
    )
    .optional(),
  references: z.array(z.object({ type: z.string(), url: z.string() })).optional(),
  database_specific: z.record(z.string(), z.unknown()).optional(),
});
export type OsvItem = z.infer<typeof osvSchema>;

/** Parsea líneas "2024-08-15T00:00:00Z,PYSEC-2021-123" de modified_id.csv. */
export function parseModifiedLine(line: string): { modified: string; id: string } | null {
  const i = line.indexOf(",");
  if (i < 0) return null;
  const modified = line.slice(0, i);
  const id = line.slice(i + 1).trim();
  return /^\d{4}-\d{2}-\d{2}T/.test(modified) && id ? { modified, id: id.includes("/") ? id.split("/").pop()! : id } : null;
}

/** Quién publica realmente el registro: OSV agrega bases de otros. */
export function osvPublisher(id: string): string {
  const p = id.split("-")[0]?.toUpperCase();
  switch (p) {
    case "GHSA":
      return "github";
    case "PYSEC":
      return "pypa";
    case "RUSTSEC":
      return "rustsec";
    case "GO":
      return "golang";
    default:
      return `osv:${p ?? "?"}`;
  }
}

const meta: SourceMeta = {
  id: "osv",
  name: "OSV.dev",
  homepage: "https://osv.dev/",
  termsUrl: "https://google.github.io/osv.dev/faq/",
  kind: "json",
  tier: "A",
  baseTrust: 70,
  publisher: "osv",
  every: "15m",
  // OSV no publica límites; nos autolimitamos a 5 requests por segundo.
  rateLimit: { max: 5, perMs: 1000 },
};

export const osvConnector: SourceConnector<unknown[], OsvItem> = {
  meta,

  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<unknown[]>> {
    const includeMal = ctx.env.OSV_INCLUDE_MAL === "true";
    const cursor = { ...(ctx.cursor ?? {}) } as Record<string, string>;
    const backfillFrom = new Date(ctx.now.getTime() - ctx.backfillDays * 86_400_000).toISOString();

    for (const eco of OSV_ECOSYSTEMS) {
      const since = ctx.mode === "incremental" && cursor[eco] ? cursor[eco]! : backfillFrom;
      const ids: string[] = [];
      let newest: string | null = null;
      try {
        await ctx.http.streamLines(`${OSV_BUCKET}/${encodeURIComponent(eco)}/modified_id.csv`, (line) => {
          const e = parseModifiedLine(line);
          if (!e) return true;
          if (e.modified <= since) return false;
          newest ??= e.modified;
          if (SKIP_PREFIXES.some((p) => e.id.startsWith(p)) || (!includeMal && e.id.startsWith("MAL-"))) return true;
          if (!ids.includes(e.id)) ids.push(e.id);
          return ids.length < MAX_PER_ECOSYSTEM;
        });
      } catch (err) {
        ctx.log.warn({ ecosystem: eco, err: (err as Error).message }, "OSV: no se pudo leer el índice del ecosistema");
        continue;
      }
      if (ids.length === 0) {
        if (newest) yield { raw: [], cursor: { ...cursor, [eco]: newest } };
        if (newest) cursor[eco] = newest;
        continue;
      }
      for (let i = 0; i < ids.length; i += PAGE) {
        const chunk = ids.slice(i, i + PAGE);
        const recs = await mapLimit(chunk, 5, async (id) => {
          try {
            return (await ctx.http.json(`${OSV_BUCKET}/${encodeURIComponent(eco)}/${encodeURIComponent(id)}.json`)).data;
          } catch (err) {
            ctx.log.warn({ id, err: (err as Error).message }, "OSV: no se pudo leer el registro");
            return null;
          }
        });
        const isLast = i + PAGE >= ids.length;
        if (isLast && newest) cursor[eco] = newest;
        yield { raw: recs.filter((r) => r !== null), cursor: isLast ? { ...cursor } : undefined };
      }
    }
  },

  parse(raw: unknown[]): ParseResult<OsvItem> {
    return parseEach(raw, osvSchema, (v) => String((v as { id?: string })?.id ?? ""));
  },

  normalize(v: OsvItem): ConnectorOutput[] {
    const ids: Identifier[] = [];
    for (const raw of [v.id, ...(v.aliases ?? [])]) {
      const id = identifierFromId(raw);
      // Los alias "BIT-..." (Bitnami) no son útiles para correlacionar.
      if (id && id.scheme !== "BIT" && !ids.some((x) => x.scheme === id.scheme && x.value === id.value)) ids.push(id);
    }
    // El CVE primero, para que el slug sea el CVE cuando existe.
    ids.sort((a, b) => (a.scheme === "CVE" ? -1 : b.scheme === "CVE" ? 1 : 0));

    const v3 = v.severity?.find((s) => s.type === "CVSS_V3");
    const v4 = v.severity?.find((s) => s.type === "CVSS_V4");
    const v3score = v3 ? cvss3BaseScore(v3.score) : null;
    const dbSeverity = typeof v.database_specific?.severity === "string" ? v.database_specific.severity : undefined;
    const cwes = Array.isArray(v.database_specific?.cwe_ids) ? (v.database_specific.cwe_ids as unknown[]).filter((c): c is string => typeof c === "string" && /^CWE-\d+$/.test(c)) : [];

    const affected: AffectedInput[] = (v.affected ?? [])
      .filter((a) => a.package)
      .slice(0, 50)
      .map((a) => {
        const ranges: VersionRange[] = [];
        const fixed: string[] = [];
        for (const r of a.ranges ?? []) {
          if (r.type === "GIT") continue;
          let introduced: string | undefined;
          for (const e of r.events) {
            if (e.introduced !== undefined) introduced = e.introduced;
            if (e.fixed !== undefined || e.last_affected !== undefined) {
              ranges.push({ type: r.type === "SEMVER" ? "SEMVER" : "ECOSYSTEM", introduced, fixed: e.fixed, lastAffected: e.last_affected });
              if (e.fixed) fixed.push(e.fixed);
              introduced = undefined;
            }
          }
          if (introduced !== undefined) ranges.push({ type: r.type === "SEMVER" ? "SEMVER" : "ECOSYSTEM", introduced });
        }
        return {
          ecosystem: normalizeEcosystem(a.package!.ecosystem),
          packageName: a.package!.name,
          purl: a.package!.purl,
          ranges: ranges.slice(0, 30),
          versions: (a.versions ?? []).slice(-50),
          fixedVersions: [...new Set(fixed)].slice(0, 20),
        };
      });

    const malware = v.id.startsWith("MAL-") || /malicious/i.test(v.summary ?? "");
    const details = toPlainText(v.details);
    const title = v.summary?.trim() || (details ? firstSentence(details, 140) : v.id);
    const url = `https://osv.dev/vulnerability/${v.id}`;

    return [
      {
        kind: "report",
        report: {
          externalId: v.id,
          publisher: osvPublisher(v.id),
          url,
          title,
          excerpt: firstSentence(details || title, 400),
          description: details || undefined,
          publishedAt: v.published ? new Date(v.published) : undefined,
          modifiedAt: new Date(v.modified),
          threatType: malware ? "malware" : "vulnerability",
          identifiers: ids,
          claims: {
            severity: dbSeverity ? severityFromText(dbSeverity) : undefined,
            cvss31: v3 && v3score != null && v3score > 0 ? { score: v3score, vector: v3.score, by: osvPublisher(v.id) } : undefined,
            cvss40: undefined,
            rejected: v.withdrawn ? true : undefined,
            patchAvailable: affected.some((a) => a.fixedVersions?.length) || undefined,
            cwes,
            extra: { osvId: v.id, cvss4Vector: v4?.score },
          },
          affected,
          references: (v.references ?? []).slice(0, 40).map((r) => ({ url: r.url, kind: osvRefKind(r.type) })),
          remediations: malware
            ? affected.map((a) => ({
                kind: "mitigation" as const,
                text: `Desinstalar ${a.packageName} (${a.ecosystem}), revisar los equipos donde se instaló y rotar las credenciales que pudieron quedar expuestas.`,
                sourceUrl: url,
              }))
            : affected
                .filter((a) => a.fixedVersions?.length)
                .map((a) => ({
                  kind: "upgrade" as const,
                  text: `Actualizar ${a.packageName} (${a.ecosystem}) a la versión ${a.fixedVersions!.at(-1)} o superior.`,
                  fixedVersion: a.fixedVersions!.at(-1),
                  sourceUrl: url,
                })),
        },
      },
    ];
  },
};

function osvRefKind(t: string): ReferenceKind {
  switch (t) {
    case "ADVISORY":
      return "advisory";
    case "FIX":
      return "patch";
    case "EVIDENCE":
      return "exploit";
    case "ARTICLE":
    case "REPORT":
      return "writeup";
    default:
      return "other";
  }
}

