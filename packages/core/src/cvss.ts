import type { Severity } from "./types.js";

export function severityFromScore(score: number | null | undefined): Severity {
  if (score == null || Number.isNaN(score)) return "unknown";
  if (score === 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  if (score < 9) return "high";
  return "critical";
}

export function severityFromText(text: string | null | undefined): Severity {
  switch ((text ?? "").toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
    case "important":
      return "high";
    case "moderate":
    case "medium":
      return "medium";
    case "low":
      return "low";
    case "none":
      return "none";
    default:
      return "unknown";
  }
}

export const SEVERITY_RANK: Record<Severity, number> = {
  unknown: -1,
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface CvssMetrics {
  version: "3.0" | "3.1" | "4.0" | "unknown";
  attackVector?: "network" | "adjacent" | "local" | "physical";
  privilegesRequired?: "none" | "low" | "high";
  userInteraction?: "none" | "required" | "passive" | "active";
  raw: Record<string, string>;
}

const AV: Record<string, CvssMetrics["attackVector"]> = { N: "network", A: "adjacent", L: "local", P: "physical" };
const PR: Record<string, CvssMetrics["privilegesRequired"]> = { N: "none", L: "low", H: "high" };
const UI3: Record<string, CvssMetrics["userInteraction"]> = { N: "none", R: "required" };
const UI4: Record<string, CvssMetrics["userInteraction"]> = { N: "none", P: "passive", A: "active" };

/** Desglosa un vector CVSS v3.x o v4.0 en métricas legibles. */
export function parseCvssVector(vector: string): CvssMetrics {
  const parts = vector.trim().split("/");
  const head = parts[0] ?? "";
  const version = head === "CVSS:3.1" ? "3.1" : head === "CVSS:3.0" ? "3.0" : head === "CVSS:4.0" ? "4.0" : "unknown";
  const raw: Record<string, string> = {};
  for (const p of parts.slice(version === "unknown" ? 0 : 1)) {
    const [k, v] = p.split(":");
    if (k && v) raw[k] = v;
  }
  const ui = version === "4.0" ? UI4 : UI3;
  return {
    version,
    attackVector: raw.AV ? AV[raw.AV] : undefined,
    privilegesRequired: raw.PR ? PR[raw.PR] : undefined,
    userInteraction: raw.UI ? ui[raw.UI] : undefined,
    raw,
  };
}

const W31 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PRu: { N: 0.85, L: 0.62, H: 0.27 },
  PRc: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundUp31(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/**
 * Puntaje base CVSS v3.x a partir del vector (OSV publica solo el vector).
 * Devuelve null si el vector no es v3 o le faltan métricas.
 */
export function cvss3BaseScore(vector: string): number | null {
  const m = parseCvssVector(vector);
  if (m.version !== "3.0" && m.version !== "3.1") return null;
  const r = m.raw;
  const pick = <T extends Record<string, number>>(table: T, k?: string) => (k && k in table ? table[k as keyof T] : undefined);
  const scopeChanged = r.S === "C";
  const av = pick(W31.AV, r.AV);
  const ac = pick(W31.AC, r.AC);
  const pr = pick(scopeChanged ? W31.PRc : W31.PRu, r.PR);
  const ui = pick(W31.UI, r.UI);
  const c = pick(W31.CIA, r.C);
  const i = pick(W31.CIA, r.I);
  const a = pick(W31.CIA, r.A);
  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined) || (r.S !== "U" && r.S !== "C")) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  if (impact <= 0) return 0;
  return scopeChanged ? roundUp31(Math.min(1.08 * (impact + exploitability), 10)) : roundUp31(Math.min(impact + exploitability, 10));
}
