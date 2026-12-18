import { compare as pep440Compare, valid as pep440Valid } from "@renovatebot/pep440";
import semver from "semver";
import type { VersionRange } from "./types.js";

/**
 * Comparación de versiones según el ecosistema:
 * semver para npm, crates.io, Go, Pub, Hex y SwiftPM; PEP 440 para PyPI;
 * y una comparación genérica por segmentos para Maven, NuGet, RubyGems, Packagist y el resto.
 */
const SEMVER_ECOS = new Set(["npm", "crates.io", "Go", "Pub", "Hex", "SwiftURL", "GitHub Actions"]);

export type VersionComparator = (a: string, b: string) => number;

export function comparatorFor(ecosystem: string | null | undefined): { cmp: VersionComparator; exact: boolean } {
  if (ecosystem && SEMVER_ECOS.has(ecosystem)) return { cmp: semverCompare, exact: true };
  if (ecosystem === "PyPI") return { cmp: pypiCompare, exact: true };
  return { cmp: genericCompare, exact: false };
}

function semverCompare(a: string, b: string): number {
  const ca = semver.valid(a.replace(/^v/, ""), { loose: true }) ?? semver.coerce(a, { includePrerelease: true })?.version;
  const cb = semver.valid(b.replace(/^v/, ""), { loose: true }) ?? semver.coerce(b, { includePrerelease: true })?.version;
  if (ca && cb) return semver.compare(ca, cb, { loose: true });
  return genericCompare(a, b);
}

function pypiCompare(a: string, b: string): number {
  if (pep440Valid(a) && pep440Valid(b)) return pep440Compare(a, b);
  return genericCompare(a, b);
}

/** Calificadores de pre-release comunes (Maven, NuGet, RubyGems), de menor a mayor. */
const QUALIFIERS = ["alpha", "a", "beta", "b", "milestone", "m", "rc", "cr", "pre", "preview", "snapshot", "", "ga", "final", "release", "sp"];

export function genericCompare(a: string, b: string): number {
  const split = (v: string) => v.replace(/^v/i, "").toLowerCase().split(/[.\-_+]/).filter((s) => s !== "");
  const pa = split(a);
  const pb = split(b);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const x = pa[i] ?? "";
    const y = pb[i] ?? "";
    if (x === y) continue;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) return Number(x) - Number(y) || 0;
    if (nx && !ny) return y === "" ? (Number(x) === 0 ? 0 : 1) : 1;
    if (!nx && ny) return x === "" ? (Number(y) === 0 ? 0 : -1) : -1;
    const qx = qualifierRank(x);
    const qy = qualifierRank(y);
    if (qx !== qy) return qx - qy;
    return x < y ? -1 : 1;
  }
  return 0;
}

function qualifierRank(q: string): number {
  const base = q.replace(/\d+$/, "");
  const i = QUALIFIERS.indexOf(base);
  return i === -1 ? QUALIFIERS.indexOf("") : i;
}

/** Evalúa una expresión estilo GHSA: ">= 1.0, < 1.2.3" o "= 2.0.0" o "<= 4". */
export function matchesExpression(version: string, expression: string, cmp: VersionComparator): boolean | null {
  const parts = expression.split(",").map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  for (const p of parts) {
    const m = /^(>=|<=|>|<|=|==)?\s*(.+)$/.exec(p);
    if (!m) return null;
    const op = m[1] ?? "=";
    const c = cmp(version, m[2]!.trim());
    const ok = op === ">=" ? c >= 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : op === "<" ? c < 0 : c === 0;
    if (!ok) return false;
  }
  return true;
}

export function inRange(version: string, r: VersionRange, cmp: VersionComparator): boolean | null {
  if (r.expression && !r.introduced && !r.lastAffected && (r.fixed === undefined || /</.test(r.expression))) {
    return matchesExpression(version, r.expression, cmp);
  }
  if (r.introduced === undefined && r.fixed === undefined && r.lastAffected === undefined) return null;
  const intro = r.introduced && r.introduced !== "0" ? cmp(version, r.introduced) >= 0 : true;
  if (!intro) return false;
  if (r.fixed) return cmp(version, r.fixed) < 0;
  if (r.lastAffected) return cmp(version, r.lastAffected) <= 0;
  return true;
}

export interface AffectedLike {
  ecosystem?: string | null;
  ranges?: VersionRange[] | null;
  versions?: string[] | null;
  fixedVersions?: string[] | null;
}

export interface VersionCheck {
  status: "affected" | "not_affected" | "unknown";
  /** Versión corregida más cercana por encima de la consultada, si se conoce. */
  fixedIn?: string;
  /** La comparación usa reglas genéricas (no exactas para este ecosistema). */
  approximate: boolean;
  matched?: VersionRange;
}

export function checkVersion(version: string, entries: AffectedLike[]): VersionCheck {
  const v = version.trim();
  let sawData = false;
  let approximate = false;
  let matched: VersionRange | undefined;
  const fixes: string[] = [];
  let cmpUsed: VersionComparator = genericCompare;

  for (const e of entries) {
    const { cmp, exact } = comparatorFor(e.ecosystem);
    cmpUsed = cmp;
    if (!exact) approximate = true;
    fixes.push(...(e.fixedVersions ?? []));
    if (e.versions?.length) {
      sawData = true;
      if (e.versions.some((x) => cmp(v, x) === 0)) matched ??= { type: "ECOSYSTEM", expression: `= ${v}` };
    }
    for (const r of e.ranges ?? []) {
      const res = inRange(v, r, cmp);
      if (res === null) continue;
      sawData = true;
      if (res) matched ??= r;
      if (r.fixed) fixes.push(r.fixed);
    }
  }

  const fixedIn = [...new Set(fixes)].filter((f) => cmpUsed(f, v) > 0).sort(cmpUsed)[0];
  if (matched) return { status: "affected", fixedIn, approximate, matched };
  return { status: sawData ? "not_affected" : "unknown", approximate, fixedIn: undefined };
}
