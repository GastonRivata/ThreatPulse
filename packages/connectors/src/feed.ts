import { XMLParser } from "fast-xml-parser";
import { decodeEntities, plainTitle, toPlainText } from "@threatpulse/core";

/** Ítem de un feed RSS 2.0, RSS 1.0 (RDF) o Atom, ya en texto plano. */
export interface FeedItem {
  id: string;
  title: string;
  link?: string;
  published?: Date;
  updated?: Date;
  /** Resumen o descripción del feed, en texto plano. */
  summary: string;
  /** Contenido completo (content:encoded / Atom content), en texto plano. Solo para extraer menciones: nunca se guarda. */
  content: string;
  categories: string[];
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@",
  // Sin expansión de entidades del DOCTYPE (evita "billion laughs"); las entidades se decodifican al pasar a texto plano.
  processEntities: false,
  htmlEntities: false,
  parseTagValue: false,
  trimValues: true,
  cdataPropName: false,
  isArray: (name) => ["item", "entry", "link", "category"].includes(name),
});

/** Texto de un nodo: primero las entidades de XML (el HTML de RSS viene escapado), después HTML → texto plano. */
const html = (v: unknown): string => toPlainText(decodeEntities(text(v)));

const text = (v: unknown): string => {
  if (v == null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  if (Array.isArray(v)) return text(v[0]);
  if (typeof v === "object") return text((v as Record<string, unknown>)["#text"] ?? "");
  return "";
};

const TZ: Record<string, string> = { CET: "+0100", CEST: "+0200", EET: "+0200", EEST: "+0300", BST: "+0100", IST: "+0530", JST: "+0900", AEST: "+1000", AEDT: "+1100" };

const date = (v: unknown): Date | undefined => {
  const s = text(v).trim().replace(/\b([A-Z]{3,4})$/, (m) => TZ[m] ?? m);
  if (!s) return undefined;
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? undefined : d;
};

export const safeUrl = (v: string | undefined): string | undefined => {
  if (!v) return undefined;
  try {
    const u = new URL(v.trim());
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : undefined;
  } catch {
    return undefined;
  }
};

function atomLink(links: unknown): string | undefined {
  if (!Array.isArray(links)) return safeUrl(text(links));
  const pick = links.find((l) => typeof l === "object" && l && ((l as Record<string, string>)["@rel"] ?? "alternate") === "alternate") ?? links[0];
  if (typeof pick === "string") return safeUrl(pick);
  return safeUrl((pick as Record<string, string> | undefined)?.["@href"] ?? text(pick));
}

export function parseFeed(xml: string): FeedItem[] {
  if (/<!ENTITY/i.test(xml)) throw new Error("feed con declaraciones ENTITY: rechazado");
  const doc = parser.parse(xml) as Record<string, any>;
  const rss = doc.rss?.channel;
  const rdf = doc["rdf:RDF"];
  const atom = doc.feed;
  const raw: any[] = rss?.item ?? rdf?.item ?? atom?.entry ?? [];
  return raw.flatMap((it): FeedItem[] => {
    const isAtom = Boolean(atom);
    const link = isAtom ? atomLink(it.link) : safeUrl(text(it.link)) ?? (it.guid?.["@isPermaLink"] !== "false" ? safeUrl(text(it.guid)) : undefined);
    const title = plainTitle(decodeEntities(text(it.title)));
    const id = (text(it.guid) || text(it.id) || it["@rdf:about"] || link || title).trim();
    if (!id || !title) return [];
    return [
      {
        id: id.slice(0, 500),
        title,
        link,
        published: date(it.pubDate ?? it.published ?? it["dc:date"] ?? it.updated),
        updated: date(it.updated ?? it["atom:updated"]),
        summary: html(it.description ?? it.summary),
        content: html(it["content:encoded"] ?? it.content),
        categories: (Array.isArray(it.category) ? it.category : []).map((c: unknown) => plainTitle(decodeEntities(text(c) || (c as Record<string, string>)?.["@term"] || ""), 80)).filter(Boolean),
      },
    ];
  });
}
