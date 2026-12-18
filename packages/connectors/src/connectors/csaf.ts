import type { SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { csafSchema, csafToReports, type CsafDoc } from "../csaf.js";
import type { ConnectorOutput, FetchContext, FetchPage, ParseResult, SourceConnector } from "../types.js";

/**
 * Conector CSAF 2.0 genérico. Lee el índice del proveedor y baja solo los documentos nuevos:
 * - "changes": directorio con changes.csv (ordenado del más nuevo al más viejo).
 * - "rolie": feed ROLIE en JSON.
 */
export interface CsafProvider {
  meta: Omit<SourceMeta, "kind" | "baseTrust" | "rateLimit" | "tier"> & { tier?: SourceMeta["tier"] };
  index: { type: "changes"; directory: string } | { type: "rolie"; feed: string };
  /** Esquema del identificador para avisos sin CVE. */
  idScheme: string;
  /** Máximo de documentos por corrida (el resto queda para la siguiente). */
  maxDocs?: number;
}

export interface CsafRaw {
  url: string;
  doc: unknown;
}

const rolieSchema = z.object({
  feed: z.object({
    entry: z.array(z.object({
      id: z.string(),
      updated: z.string(),
      link: z.array(z.object({ rel: z.string(), href: z.string() })),
    }).passthrough()),
  }).passthrough(),
});

const MAX_DOC_BYTES = 25 * 1024 * 1024;

export function createCsafConnector(p: CsafProvider): SourceConnector<CsafRaw, { url: string; doc: CsafDoc }> {
  const meta: SourceMeta = { ...p.meta, tier: p.meta.tier ?? "A", kind: "csaf", baseTrust: 70, rateLimit: { max: 1, perMs: 1000 } };
  const maxDocs = p.maxDocs ?? 200;

  return {
    meta,

    async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<CsafRaw>> {
      const since = typeof ctx.cursor?.since === "string" ? ctx.cursor.since : new Date(ctx.now.getTime() - ctx.backfillDays * 86_400_000).toISOString();
      const sinceMs = Date.parse(since);
      // Documentos con fecha de cambio posterior al cursor, del más viejo al más nuevo.
      const pending: { url: string; updated: string }[] = [];

      if (p.index.type === "changes") {
        const base = p.index.directory.replace(/\/?$/, "/");
        await ctx.http.streamLines(`${base}changes.csv`, (line) => {
          const m = /^"?([^",]+)"?\s*,\s*"?([^",]+)"?/.exec(line);
          if (!m) return true;
          const t = Date.parse(m[2]!);
          if (!Number.isFinite(t) || t <= sinceMs) return false; // el índice va del más nuevo al más viejo
          if (/^[\w./-]+\.json$/.test(m[1]!) && !m[1]!.includes("..")) pending.push({ url: new URL(m[1]!, base).toString(), updated: new Date(t).toISOString() });
          return pending.length < 5000;
        });
      } else {
        const res = await ctx.http.json(p.index.feed, { maxBytes: 30 * 1024 * 1024 });
        const feed = rolieSchema.safeParse(res.data);
        if (!feed.success) throw new Error(`ROLIE inválido en ${p.index.feed}`);
        for (const e of feed.data.feed.entry) {
          const t = Date.parse(e.updated);
          const self = e.link.find((l) => l.rel === "self")?.href;
          if (self && /^https:\/\//.test(self) && Number.isFinite(t) && t > sinceMs) pending.push({ url: self, updated: new Date(t).toISOString() });
        }
      }

      // Un mismo documento puede figurar varias veces: queda su cambio más reciente.
      const latest = new Map<string, string>();
      for (const d of pending) if (!latest.has(d.url) || latest.get(d.url)! < d.updated) latest.set(d.url, d.updated);
      const ordered = [...latest.entries()].sort((a, b) => a[1].localeCompare(b[1])).slice(0, maxDocs);
      if (latest.size > ordered.length) ctx.log.info({ pending: latest.size, now: ordered.length }, "CSAF: quedan documentos para la próxima corrida");

      for (const [url, updated] of ordered) {
        if (ctx.signal.aborted) return;
        try {
          const { data } = await ctx.http.json(url, { maxBytes: MAX_DOC_BYTES });
          yield { raw: { url, doc: data }, cursor: { since: updated } };
        } catch (err) {
          // Un documento roto no frena al resto; se registra y se sigue.
          ctx.log.warn({ url, err: (err as Error).message }, "CSAF: no se pudo leer el documento");
          yield { raw: { url, doc: null }, cursor: { since: updated } };
        }
      }
    },

    parse(raw: CsafRaw): ParseResult<{ url: string; doc: CsafDoc }> {
      const r = csafSchema.safeParse(raw.doc);
      if (!r.success) return { items: [], rejected: [{ reason: `CSAF inválido: ${r.error.issues[0]?.path.join(".")}: ${r.error.issues[0]?.message}`, sample: raw.url }] };
      return { items: [{ url: raw.url, doc: r.data }], rejected: [] };
    },

    normalize({ url, doc }): ConnectorOutput[] {
      // VEX y avisos retirados no son avisos de seguridad nuevos.
      if (doc.document.category === "csaf_vex" || doc.document.tracking.status === "draft") return [];
      return csafToReports(doc, { url, idScheme: p.idScheme }).map((report) => ({ kind: "report", report }));
    },
  };
}

export const CSAF_PROVIDERS: CsafProvider[] = [
  {
    meta: { id: "msrc", name: "Microsoft MSRC", homepage: "https://msrc.microsoft.com/update-guide", publisher: "microsoft", every: "2h" },
    index: { type: "changes", directory: "https://msrc.microsoft.com/csaf/advisories/" },
    idScheme: "MSRC",
  },
  {
    meta: { id: "cisco-psirt", name: "Cisco PSIRT", homepage: "https://sec.cloudapps.cisco.com/security/center/publicationListing.x", publisher: "cisco", every: "2h" },
    index: { type: "changes", directory: "https://www.cisco.com/.well-known/csaf/" },
    idScheme: "CISCO-SA",
    maxDocs: 60,
  },
  {
    meta: { id: "redhat", name: "Red Hat Product Security", homepage: "https://access.redhat.com/security/security-updates/", publisher: "redhat", every: "2h" },
    index: { type: "changes", directory: "https://security.access.redhat.com/data/csaf/v2/advisories/" },
    idScheme: "RHSA",
    maxDocs: 150,
  },
  {
    meta: { id: "siemens-prodcert", name: "Siemens ProductCERT", homepage: "https://cert-portal.siemens.com/productcert/", publisher: "siemens", every: "2h" },
    index: { type: "rolie", feed: "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json" },
    idScheme: "SSA",
    maxDocs: 60,
  },
];

export const csafConnectors = CSAF_PROVIDERS.map(createCsafConnector);
