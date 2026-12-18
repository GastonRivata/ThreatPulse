import { createHash } from "node:crypto";
import {
  extractCves, firstSentence, truncate,
  type NormalizedReport, type SourceMeta, type ThreatType,
} from "@threatpulse/core";
import { parseFeed, type FeedItem } from "../feed.js";
import { assertRobotsAllowed } from "../robots.js";
import type { ConnectorOutput, FetchContext, FetchPage, ParseResult, SourceConnector } from "../types.js";

/**
 * Conector genérico para feeds RSS/Atom.
 * - advisory: avisos oficiales (fabricantes y CERTs). Guarda un extracto breve del aviso.
 * - research / news / signal: blogs, medios y señales. Nunca guarda el artículo:
 *   solo título, fecha, enlace y un resumen propio armado con lo que se detectó.
 */
export type FeedKind = "advisory" | "research" | "news" | "signal";

export interface FeedConfig {
  meta: Omit<SourceMeta, "kind" | "baseTrust" | "rateLimit"> & Partial<Pick<SourceMeta, "rateLimit">>;
  url: string;
  kind: FeedKind;
  /** Identificador propio del aviso (VU#…, USN-…), usado cuando no menciona CVEs. */
  idPattern?: { scheme: string; re: RegExp };
  /** Fabricante de los productos, para avisos de un solo fabricante. */
  vendor?: string;
  /** Buscar CVEs también en el contenido completo (no solo título y resumen). */
  cvesFromContent?: boolean;
  /** Idioma de los textos del feed, para el resumen propio. */
  lang?: string;
}

const BASE_TRUST = { A: 70, B: 55, C: 40, D: 20 } as const;
const MAX_MENTIONS = 15;
const SEEN_KEEP = 400;

const hash = (s: string) => createHash("sha1").update(s).digest("hex").slice(0, 12);

/** Clasificación por palabras clave para notas sin CVE. Null: no parece una amenaza concreta. */
export function classifyThreat(text: string): ThreatType | null {
  const t = text.toLowerCase();
  if (/\bransomware\b/.test(t)) return "ransomware";
  if (/\b(data breach|breach|leak(ed)?|stolen data|exposed data|filtraci[oó]n|brecha de datos)\b/.test(t)) return "data_breach";
  if (/\b(phishing|smishing|vishing)\b/.test(t)) return "phishing";
  if (/\b(malware|trojan|stealer|infostealer|botnet|backdoor|loader|rat|rootkit|wiper|spyware|worm)\b/.test(t)) return "malware";
  if (/\b(zero[- ]day|0-day|exploit(ed|ation)?|actively exploited|vulnerabilit(y|ies)|flaw|rce|vulnerabilidad)\b/.test(t)) return "vulnerability";
  if (/\b(apt\d*|threat actor|campaign|hackers?|attack(s|ers)?|espionage|campaña|ataque)\b/.test(t)) return "campaign";
  return null;
}

export function createFeedConnector(cfg: FeedConfig): SourceConnector<FeedItem[], FeedItem> {
  const meta: SourceMeta = {
    rateLimit: { max: 2, perMs: 1000 },
    ...cfg.meta,
    kind: "rss",
    baseTrust: BASE_TRUST[cfg.meta.tier],
  };

  const connector: SourceConnector<FeedItem[], FeedItem> & { cfg: FeedConfig } = {
    meta,
    cfg,

    async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<FeedItem[]>> {
      await assertRobotsAllowed(ctx.http, cfg.url);
      const etag = typeof ctx.cursor?.etag === "string" ? ctx.cursor.etag : null;
      const lastModified = typeof ctx.cursor?.lastModified === "string" ? ctx.cursor.lastModified : null;
      const seen = new Set(Array.isArray(ctx.cursor?.seen) ? (ctx.cursor.seen as string[]) : []);
      const res = await ctx.http.request(cfg.url, {
        etag,
        lastModified,
        maxBytes: 8 * 1024 * 1024,
        headers: { accept: "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8" },
      });
      if (res.notModified) return;
      const all = parseFeed(res.body.toString("utf8"));
      const since = ctx.now.getTime() - ctx.backfillDays * 86_400_000;
      const fresh = all.filter((i) => !seen.has(i.id) && (!i.published || i.published.getTime() >= since));
      const nextSeen = [...all.map((i) => i.id), ...seen].filter((v, i, a) => a.indexOf(v) === i).slice(0, SEEN_KEEP);
      yield { raw: fresh, cursor: { etag: res.etag, lastModified: res.lastModified, seen: nextSeen }, httpStatus: res.status };
    },

    parse(raw: FeedItem[]): ParseResult<FeedItem> {
      return { items: raw, rejected: [] };
    },

    normalize(item: FeedItem): ConnectorOutput[] {
      const report = feedItemToReport(cfg, meta, item);
      return report ? [{ kind: "report", report }] : [];
    },
  };
  return connector;
}

export function feedItemToReport(cfg: FeedConfig, meta: SourceMeta, item: FeedItem): NormalizedReport | null {
  const haystack = [item.title, item.summary, cfg.cvesFromContent ? item.content : ""].join("\n");
  const cves = extractCves(haystack).slice(0, MAX_MENTIONS);
  const ownId = cfg.idPattern ? cfg.idPattern.re.exec(`${item.title} ${item.link ?? ""} ${item.id}`)?.[0] : undefined;
  const official = cfg.kind === "advisory";

  let threatType: ThreatType = "vulnerability";
  if (!cves.length) {
    const guessed = classifyThreat(`${item.title} ${item.summary}`);
    // Notas sin CVE y sin señales de una amenaza concreta (guías, opinión, eventos) no se cargan.
    if (!guessed && !official) return null;
    threatType = guessed ?? "vulnerability";
  }

  const identifiers = ownId
    ? [{ scheme: cfg.idPattern!.scheme, value: ownId.replace(/^VU#/, "VU#").toUpperCase() }]
    : [{ scheme: "REF", value: `${meta.id}-${hash(item.link ?? item.id)}` }];

  // Resumen: los avisos oficiales guardan un extracto breve; el resto, un texto propio sin copiar la nota.
  const excerpt = official
    ? truncate(firstSentence(item.summary || item.content, 300), 300) || undefined
    : ownSummary(meta.name, cves, threatType, cfg.lang);

  return {
    externalId: item.id,
    url: item.link,
    title: item.title,
    excerpt,
    publishedAt: item.published,
    modifiedAt: item.updated,
    threatType,
    identifiers,
    mentions: cves.length ? cves : undefined,
    claims: {
      vendorAdvisory: official || undefined,
      extra: { feedKind: cfg.kind, ...(item.categories.length ? { categories: item.categories.slice(0, 10) } : {}) },
    },
    affected: official && cfg.vendor ? [{ vendor: cfg.vendor }] : undefined,
    references: item.link ? [{ url: item.link, kind: official ? "advisory" : "writeup" }] : undefined,
  };
}

const TYPE_ES: Record<ThreatType, string> = {
  vulnerability: "una vulnerabilidad", exploit: "un exploit", malware: "malware", ransomware: "ransomware",
  campaign: "una campaña o actividad de atacantes", phishing: "phishing", data_breach: "una filtración de datos", ioc_batch: "indicadores",
};

/** Resumen propio: no reproduce texto de la nota. */
export function ownSummary(source: string, cves: string[], type: ThreatType, _lang?: string): string {
  if (cves.length) return `${source} publicó una nota que menciona ${cves.slice(0, 5).join(", ")}${cves.length > 5 ? ` y ${cves.length - 5} más` : ""}.`;
  return `${source} publicó una nota sobre ${TYPE_ES[type]}. Leé el detalle en la fuente.`;
}
