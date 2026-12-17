import type { Identifier } from "./types.js";

const CVE_RE = /\bCVE-\d{4}-\d{4,}\b/gi;

export function normalizeCve(value: string): string | null {
  const m = /^CVE-(\d{4})-(\d{4,})$/i.exec(value.trim());
  return m ? `CVE-${m[1]}-${m[2]}` : null;
}

/** Extrae CVEs mencionados en un texto libre (títulos, resúmenes de medios). */
export function extractCves(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(CVE_RE)) {
    const n = normalizeCve(m[0]);
    if (n) found.add(n);
  }
  return [...found];
}

/** Deduce el esquema de un identificador (CVE, GHSA, PYSEC, GO, RUSTSEC...). */
export function identifierFromId(raw: string): Identifier | null {
  const value = raw.trim();
  const cve = normalizeCve(value);
  if (cve) return { scheme: "CVE", value: cve };
  if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i.test(value)) return { scheme: "GHSA", value: `GHSA-${value.slice(5).toLowerCase()}` };
  const m = /^([A-Z][A-Z0-9]*)-(.+)$/i.exec(value);
  if (m?.[1]) return { scheme: m[1].toUpperCase(), value };
  return null;
}

/** Orden de preferencia para elegir el ID "principal" de una amenaza. */
const SCHEME_RANK: Record<string, number> = { CVE: 0, GHSA: 1 };

export function sortIdentifiers(ids: Identifier[]): Identifier[] {
  const unique = new Map<string, Identifier>();
  for (const id of ids) unique.set(`${id.scheme}:${id.value}`, id);
  return [...unique.values()].sort(
    (a, b) => (SCHEME_RANK[a.scheme] ?? 9) - (SCHEME_RANK[b.scheme] ?? 9) || a.value.localeCompare(b.value),
  );
}

export function slugFor(id: Identifier): string {
  return id.value.toLowerCase().replace(/[^a-z0-9-]+/g, "-");
}
