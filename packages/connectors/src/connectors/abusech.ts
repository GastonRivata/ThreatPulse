import { guessIocType, normalizeIoc, plainTitle, type IocInput, type IocType, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import type { ConnectorOutput, FetchContext, FetchPage, ParseResult, SourceConnector } from "../types.js";

/**
 * abuse.ch (ThreatFox, URLhaus, MalwareBazaar). Requiere ABUSECH_AUTH_KEY (gratuita en auth.abuse.ch).
 * Los IoCs se agrupan por familia de malware: cada familia es una amenaza y sus IoCs cuelgan de ella.
 * MalwareBazaar: solo metadatos (hashes, familia, tipo). Nunca se descargan muestras.
 */
const parseDate = (s: string | null | undefined): Date | undefined => {
  if (!s) return undefined;
  const d = new Date(s.replace(" UTC", "Z").replace(" ", "T"));
  return Number.isNaN(d.getTime()) ? undefined : d;
};

/** Clave estable de familia: "Agent Tesla", "AgentTesla" y "win.agent_tesla" → "agenttesla". */
export function familyKey(name: string): string {
  return name.toLowerCase().replace(/^(win|elf|osx|apk|js|jar|ps1|py)\./, "").replace(/[^a-z0-9]/g, "").slice(0, 60);
}

export interface FamilyGroup {
  family: string;
  key: string;
  aliases: string[];
  ransomware: boolean;
  iocs: IocInput[];
  tags: string[];
  firstSeen?: Date;
  lastSeen?: Date;
  refs: string[];
}

function groupBy<T>(items: T[], f: (t: T) => { family: string; aliases?: string[]; ioc: IocInput | null; tags?: string[]; ref?: string }): FamilyGroup[] {
  const map = new Map<string, FamilyGroup>();
  for (const it of items) {
    const { family, aliases = [], ioc, tags = [], ref } = f(it);
    if (!ioc) continue;
    const key = familyKey(family) || "unknown";
    const g = map.get(key) ?? { family, key, aliases: [], ransomware: false, iocs: [], tags: [], refs: [] };
    g.iocs.push(ioc);
    for (const a of aliases) if (a && !g.aliases.includes(a)) g.aliases.push(a);
    for (const t of tags) if (t && !g.tags.includes(t)) g.tags.push(t);
    if (ref && /^https:\/\//.test(ref) && !g.refs.includes(ref)) g.refs.push(ref);
    if (/ransom/i.test([family, ...tags].join(" "))) g.ransomware = true;
    const seen = ioc.firstSeen;
    if (seen && (!g.firstSeen || seen < g.firstSeen)) g.firstSeen = seen;
    const last = ioc.lastSeen ?? ioc.firstSeen;
    if (last && (!g.lastSeen || last > g.lastSeen)) g.lastSeen = last;
    map.set(key, g);
  }
  return [...map.values()];
}

function familyReport(sourceId: string, sourceName: string, g: FamilyGroup, day: string, homepage: string): ConnectorOutput {
  return {
    kind: "report",
    report: {
      externalId: `${g.key}:${day}`,
      url: homepage,
      title: plainTitle(`${g.family}: indicadores recientes`),
      excerpt: `${sourceName} reportó ${g.iocs.length} indicador${g.iocs.length === 1 ? "" : "es"} de ${g.family}.`,
      publishedAt: g.firstSeen,
      modifiedAt: g.lastSeen,
      threatType: g.ransomware ? "ransomware" : g.key === "unknown" ? "ioc_batch" : "malware",
      identifiers: [{ scheme: "MALWARE", value: g.key === "unknown" ? `${sourceId}-sin-familia` : g.key }],
      claims: { extra: { family: g.family, tags: g.tags.slice(0, 20) } },
      iocs: g.iocs.slice(0, 2000),
      tags: g.key === "unknown" ? [] : [{ kind: "family", value: g.family, aliases: g.aliases.slice(0, 10) }],
      references: g.refs.slice(0, 10).map((url) => ({ url, kind: "writeup" as const })),
    },
  };
}

const okEnvelope = z.object({ query_status: z.string() }).passthrough();

// ---------- ThreatFox ----------
const TF_TYPE: Record<string, IocType> = { "ip:port": "ipv4", domain: "domain", url: "url", md5_hash: "md5", sha1_hash: "sha1", sha256_hash: "sha256" };
export const threatFoxItem = z.object({
  ioc: z.string().max(2048),
  ioc_type: z.string(),
  malware: z.string().nullable().optional(),
  malware_printable: z.string().nullable().optional(),
  malware_alias: z.string().nullable().optional(),
  confidence_level: z.number().int().min(0).max(100).nullable().optional(),
  first_seen: z.string().nullable().optional(),
  last_seen: z.string().nullable().optional(),
  reference: z.string().nullable().optional(),
  tags: z.array(z.string()).nullable().optional(),
}).passthrough();
type TfItem = z.infer<typeof threatFoxItem>;

const abuseMeta = (id: string, name: string, homepage: string, every: string): SourceMeta => ({
  id, name, homepage, termsUrl: "https://abuse.ch/terms-of-use/", kind: "api", tier: "B", baseTrust: 55, publisher: "abuse.ch",
  every, rateLimit: { max: 1, perMs: 2000 }, apiKeyEnv: "ABUSECH_AUTH_KEY", requiresKey: true,
});

const authHeaders = (ctx: FetchContext) => ({ "Auth-Key": ctx.env.ABUSECH_AUTH_KEY ?? "" });
const todayOf = (d: Date) => d.toISOString().slice(0, 10);

export const threatFoxConnector: SourceConnector<{ data: unknown; day: string }, FamilyGroup> & { sourceName: string } = {
  meta: abuseMeta("threatfox", "abuse.ch ThreatFox", "https://threatfox.abuse.ch", "30m"),
  sourceName: "ThreatFox",
  async *fetch(ctx) {
    const days = ctx.mode === "backfill" ? Math.min(7, Math.max(1, ctx.backfillDays)) : 1;
    const { data, res } = await ctx.http.json("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST", body: JSON.stringify({ query: "get_iocs", days }), headers: { ...authHeaders(ctx), "content-type": "application/json" }, maxBytes: 50 * 1024 * 1024,
    });
    yield { raw: { data, day: todayOf(ctx.now) }, cursor: { lastRun: ctx.now.toISOString() }, httpStatus: res.status };
  },
  parse(raw): ParseResult<FamilyGroup> {
    const env = okEnvelope.safeParse(raw.data);
    if (!env.success) return { items: [], rejected: [{ reason: "respuesta de ThreatFox inválida" }] };
    if (env.data.query_status === "no_result") return { items: [], rejected: [] };
    if (env.data.query_status !== "ok") return { items: [], rejected: [{ reason: `ThreatFox: ${env.data.query_status}` }] };
    const list = Array.isArray((raw.data as { data?: unknown }).data) ? ((raw.data as { data: unknown[] }).data) : [];
    const valid: TfItem[] = [];
    let bad = 0;
    for (const v of list) {
      const r = threatFoxItem.safeParse(v);
      if (r.success) valid.push(r.data);
      else bad++;
    }
    const items = groupBy(valid, (x) => {
      const type = TF_TYPE[x.ioc_type] ?? guessIocType(x.ioc);
      const value = type ? normalizeIoc(type, x.ioc) : null;
      return {
        family: x.malware_printable || x.malware || "Desconocido",
        aliases: (x.malware_alias ?? "").split(",").map((s) => s.trim()).filter(Boolean),
        ioc: type && value ? { type, value, firstSeen: parseDate(x.first_seen), lastSeen: parseDate(x.last_seen), confidence: x.confidence_level ?? undefined } : null,
        tags: x.tags ?? [],
        ref: x.reference ?? undefined,
      };
    }).map((g) => ({ ...g, day: raw.day }));
    return { items: items.map((g) => Object.assign(g, { day: raw.day })), rejected: bad ? [{ reason: `${bad} IoCs con formato inválido` }] : [] };
  },
  normalize(g) {
    return [familyReport("threatfox", "ThreatFox", g, (g as FamilyGroup & { day: string }).day, "https://threatfox.abuse.ch")];
  },
};

// ---------- URLhaus ----------
export const urlhausItem = z.object({
  url: z.string().max(2048),
  url_status: z.string().optional(),
  date_added: z.string().optional(),
  threat: z.string().nullable().optional(),
  tags: z.array(z.string()).nullable().optional(),
  urlhaus_reference: z.string().optional(),
}).passthrough();

export const urlhausConnector: SourceConnector<{ data: unknown; day: string }, FamilyGroup> = {
  meta: abuseMeta("urlhaus", "abuse.ch URLhaus", "https://urlhaus.abuse.ch", "30m"),
  async *fetch(ctx) {
    const { data, res } = await ctx.http.json("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/", { method: "POST", headers: authHeaders(ctx), maxBytes: 30 * 1024 * 1024 });
    yield { raw: { data, day: todayOf(ctx.now) }, cursor: { lastRun: ctx.now.toISOString() }, httpStatus: res.status };
  },
  parse(raw): ParseResult<FamilyGroup> {
    const env = okEnvelope.safeParse(raw.data);
    if (!env.success || !["ok", "no_results"].includes(env.data.query_status)) return { items: [], rejected: [{ reason: `URLhaus: ${env.success ? env.data.query_status : "respuesta inválida"}` }] };
    const list = Array.isArray((raw.data as { urls?: unknown }).urls) ? (raw.data as { urls: unknown[] }).urls : [];
    const valid = list.flatMap((v) => {
      const r = urlhausItem.safeParse(v);
      return r.success ? [r.data] : [];
    });
    // Familia: la primera etiqueta que no sea genérica (arquitectura, formato).
    const GENERIC = /^(elf|exe|dll|zip|rar|js|vbs|ps1|bat|mips|arm\d*|x86|x64|mozi|32-bit|64-bit|opendir|ua-wget|ascii|encoded|doc|xls|html)$/i;
    const items = groupBy(valid, (x) => {
      const value = normalizeIoc("url", x.url);
      const family = (x.tags ?? []).find((t) => !GENERIC.test(t)) ?? "";
      return { family: family || "Desconocido", ioc: value ? { type: "url" as const, value, firstSeen: parseDate(x.date_added) } : null, tags: x.tags ?? [] };
    });
    return { items: items.map((g) => Object.assign(g, { day: raw.day })), rejected: list.length > valid.length ? [{ reason: `${list.length - valid.length} URLs inválidas` }] : [] };
  },
  normalize(g) {
    return [familyReport("urlhaus", "URLhaus", g, (g as FamilyGroup & { day: string }).day, "https://urlhaus.abuse.ch")];
  },
};

// ---------- MalwareBazaar (solo metadatos) ----------
export const bazaarItem = z.object({
  sha256_hash: z.string(),
  sha1_hash: z.string().nullable().optional(),
  md5_hash: z.string().nullable().optional(),
  first_seen: z.string().nullable().optional(),
  last_seen: z.string().nullable().optional(),
  file_type: z.string().nullable().optional(),
  signature: z.string().nullable().optional(),
  tags: z.array(z.string()).nullable().optional(),
}).passthrough();

export const malwareBazaarConnector: SourceConnector<{ data: unknown; day: string }, FamilyGroup> = {
  meta: abuseMeta("malwarebazaar", "abuse.ch MalwareBazaar", "https://bazaar.abuse.ch", "1h"),
  async *fetch(ctx) {
    // get_recent devuelve metadatos; nunca se usa get_file.
    const { data, res } = await ctx.http.json("https://mb-api.abuse.ch/api/v1/", {
      method: "POST", body: "query=get_recent&selector=100", headers: { ...authHeaders(ctx), "content-type": "application/x-www-form-urlencoded" }, maxBytes: 20 * 1024 * 1024,
    });
    yield { raw: { data, day: todayOf(ctx.now) }, cursor: { lastRun: ctx.now.toISOString() }, httpStatus: res.status };
  },
  parse(raw): ParseResult<FamilyGroup> {
    const env = okEnvelope.safeParse(raw.data);
    if (!env.success || env.data.query_status !== "ok") return { items: [], rejected: [{ reason: `MalwareBazaar: ${env.success ? env.data.query_status : "respuesta inválida"}` }] };
    const list = Array.isArray((raw.data as { data?: unknown }).data) ? (raw.data as { data: unknown[] }).data : [];
    const valid = list.flatMap((v) => {
      const r = bazaarItem.safeParse(v);
      return r.success ? [r.data] : [];
    });
    const items = groupBy(valid, (x) => {
      const value = normalizeIoc("sha256", x.sha256_hash);
      return { family: x.signature || "Desconocido", ioc: value ? { type: "sha256" as const, value, firstSeen: parseDate(x.first_seen), lastSeen: parseDate(x.last_seen) } : null, tags: x.tags ?? [] };
    });
    return { items: items.map((g) => Object.assign(g, { day: raw.day })), rejected: [] };
  },
  normalize(g) {
    return [familyReport("malwarebazaar", "MalwareBazaar", g, (g as FamilyGroup & { day: string }).day, "https://bazaar.abuse.ch")];
  },
};
