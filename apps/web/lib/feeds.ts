import "server-only";
import { createHash } from "node:crypto";
import type { Filters } from "@threatpulse/core";
import { buildOrderBy, buildWhere, prefilterIds } from "@threatpulse/db";
import { prisma } from "@/lib/db";
import { aiVisible } from "@/lib/site";

export const FEED_ITEMS = 50;
export type FeedFormat = "rss" | "atom";

/** Escapa texto para XML y quita los caracteres que XML 1.0 no admite. */
export function xml(s: string): string {
  return s
    .replace(/[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, "")
    .replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!);
}

/** Texto de la descripción: resumen propio (o el de la fuente acotado), nunca el artículo completo. */
function plain(md: string | null, max: number): string {
  if (!md) return "";
  const s = md.replace(/```[\s\S]*?```/g, " ").replace(/[`*_#>\[\]]/g, "").replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s;
}

export async function feedItems(f: Filters) {
  // Un feed lista lo más nuevo primero; `sort=updated` lo ordena por última actualización.
  const sort = f.sort === "updated" ? "updated" : "recent";
  const { ids } = await prefilterIds(prisma, f);
  return prisma.threat.findMany({
    where: buildWhere(f, ids),
    orderBy: buildOrderBy(sort),
    take: FEED_ITEMS,
    select: {
      slug: true, title: true, severity: true, cvss31Score: true, cvss40Score: true, epssPercentile: true, isKev: true,
      hasPublicExploit: true, priorityBand: true, publishedAt: true, firstSeenAt: true, updatedAt: true,
      summaryTechnical: true, aiSummary: true, identifiers: { select: { scheme: true, value: true } },
    },
  });
}
type Item = Awaited<ReturnType<typeof feedItems>>[number];

const SEVERITY: Record<string, string> = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", none: "Ninguna", unknown: "Sin dato" };

function itemText(t: Item): string {
  const facts = [
    `Severidad: ${SEVERITY[t.severity] ?? t.severity}${t.cvss31Score != null ? ` (CVSS ${t.cvss31Score})` : t.cvss40Score != null ? ` (CVSS ${t.cvss40Score})` : ""}`,
    `Prioridad: ${t.priorityBand}`,
    t.isKev ? "Explotada activamente (CISA KEV)" : null,
    t.hasPublicExploit ? "Exploit público" : null,
    t.epssPercentile != null ? `EPSS: percentil ${Math.round(t.epssPercentile * 100)}` : null,
  ].filter(Boolean).join(" · ");
  const summary = aiVisible() && t.aiSummary ? `${t.aiSummary} (Resumen generado con IA; verificá con las fuentes.)` : plain(t.summaryTechnical, 400);
  return summary ? `${summary}\n\n${facts}` : facts;
}

const mainId = (t: Item) => (t.identifiers.find((i) => i.scheme === "CVE") ?? t.identifiers[0])?.value;
const itemTitle = (t: Item) => {
  const id = mainId(t);
  return `[${t.priorityBand}] ${id && !t.title.includes(id) ? `${id}: ` : ""}${t.title}`;
};
const itemDate = (t: Item) => t.publishedAt ?? t.firstSeenAt;

export interface FeedMeta {
  title: string;
  description: string;
  /** Página web equivalente (el listado con los mismos filtros). */
  link: string;
  /** URL del propio feed. */
  self: string;
  site: string;
}

export function renderRss(meta: FeedMeta, items: Item[]): string {
  const last = items.reduce<Date | null>((m, t) => (!m || t.updatedAt > m ? t.updatedAt : m), null) ?? new Date(0);
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
<title>${xml(meta.title)}</title>
<link>${xml(meta.link)}</link>
<description>${xml(meta.description)}</description>
<language>es</language>
<lastBuildDate>${last.toUTCString()}</lastBuildDate>
<ttl>15</ttl>
<atom:link href="${xml(meta.self)}" rel="self" type="application/rss+xml"/>
${items
  .map((t) => {
    const url = `${meta.site}/amenaza/${t.slug}`;
    return `<item>
<title>${xml(itemTitle(t))}</title>
<link>${xml(url)}</link>
<guid isPermaLink="true">${xml(url)}</guid>
<pubDate>${itemDate(t).toUTCString()}</pubDate>
<description>${xml(itemText(t))}</description>
<category>${xml(SEVERITY[t.severity] ?? t.severity)}</category>
${t.isKev ? "<category>CISA KEV</category>\n" : ""}</item>`;
  })
  .join("\n")}
</channel>
</rss>
`;
}

export function renderAtom(meta: FeedMeta, items: Item[]): string {
  const last = items.reduce<Date | null>((m, t) => (!m || t.updatedAt > m ? t.updatedAt : m), null) ?? new Date(0);
  return `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="es">
<title>${xml(meta.title)}</title>
<subtitle>${xml(meta.description)}</subtitle>
<id>${xml(meta.self)}</id>
<link rel="self" type="application/atom+xml" href="${xml(meta.self)}"/>
<link rel="alternate" type="text/html" href="${xml(meta.link)}"/>
<updated>${last.toISOString()}</updated>
<author><name>ThreatPulse</name></author>
<generator>ThreatPulse</generator>
${items
  .map((t) => {
    const url = `${meta.site}/amenaza/${t.slug}`;
    return `<entry>
<title>${xml(itemTitle(t))}</title>
<id>${xml(url)}</id>
<link rel="alternate" type="text/html" href="${xml(url)}"/>
<published>${itemDate(t).toISOString()}</published>
<updated>${t.updatedAt.toISOString()}</updated>
<summary>${xml(itemText(t))}</summary>
<category term="${xml(t.severity)}" label="${xml(SEVERITY[t.severity] ?? t.severity)}"/>
${t.isKev ? '<category term="kev" label="CISA KEV"/>\n' : ""}</entry>`;
  })
  .join("\n")}
</feed>
`;
}

/** Respuesta con ETag: los lectores que repiten el pedido reciben 304 si nada cambió. */
export function feedResponse(request: Request, format: FeedFormat, body: string, headers: Record<string, string>): Response {
  const etag = `"${createHash("sha256").update(body).digest("base64url").slice(0, 27)}"`;
  const common = {
    "Cache-Control": "public, max-age=300",
    "Access-Control-Allow-Origin": "*",
    ...headers,
    ETag: etag,
  };
  if (request.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers: common });
  const type = format === "atom" ? "application/atom+xml" : "application/rss+xml";
  return new Response(body, { status: 200, headers: { ...common, "Content-Type": `${type}; charset=utf-8` } });
}

/** Feed público con los filtros de la URL, o el de una vista guardada (por su token). */
export async function serveFeed(request: Request, format: FeedFormat, source: { filters: Filters; title: string; query: string; private?: boolean }, site: string) {
  const items = await feedItems(source.filters);
  const url = new URL(request.url);
  const meta: FeedMeta = {
    title: source.title,
    description: "Amenazas y vulnerabilidades de ThreatPulse. Los datos vienen de fuentes externas: verificá cada ficha antes de actuar.",
    link: `${site}/${source.query ? `?${source.query}` : ""}`,
    self: `${site}${url.pathname}${url.search}`,
    site,
  };
  const body = format === "atom" ? renderAtom(meta, items) : renderRss(meta, items);
  // El enlace de una vista guardada es secreto: que no lo guarden cachés compartidas.
  return feedResponse(request, format, body, source.private ? { "Cache-Control": "private, max-age=300", "Referrer-Policy": "no-referrer" } : {});
}
