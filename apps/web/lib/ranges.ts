import type { VersionRange } from "@threatpulse/core";

export function readRanges(value: unknown): VersionRange[] {
  return Array.isArray(value) ? (value.filter((r) => r && typeof r === "object") as VersionRange[]) : [];
}

/** Texto legible de un rango: ">= 2.0.0, < 2.15.0". */
export function rangeText(r: VersionRange): string {
  if (r.expression) return r.expression;
  // Commits de git: se acortan como en GitHub.
  r = { ...r, introduced: r.introduced && shortVersion(r.introduced), fixed: r.fixed && shortVersion(r.fixed), lastAffected: r.lastAffected && shortVersion(r.lastAffected) };
  const parts: string[] = [];
  if (r.introduced && r.introduced !== "0") parts.push(`>= ${r.introduced}`);
  if (r.fixed) parts.push(`< ${r.fixed}`);
  else if (r.lastAffected) parts.push(`<= ${r.lastAffected}`);
  return parts.length ? parts.join(", ") : "*";
}

export function rangesText(value: unknown): string {
  const rs = readRanges(value).map(rangeText);
  return rs.length ? [...new Set(rs)].join("; ") : "—";
}

/** Hashes de commit (40 hex) se muestran con 12 caracteres. */
export const shortVersion = (v: string) => (/^[0-9a-f]{40}$/i.test(v) ? v.slice(0, 12) : v);
