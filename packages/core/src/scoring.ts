import { SEVERITY_RANK, severityFromScore } from "./cvss.js";
import type { ReportClaims, SourceTier } from "./types.js";

export interface ScoreStep {
  /** Clave estable de la regla, para i18n. */
  rule: string;
  /** Cambio que aplicó la regla (puntos). Para topes y fijaciones, el valor resultante. */
  delta: number;
  /** Texto de evidencia legible (fuente, fecha, valor). */
  evidence?: string;
}

export interface ScoreResult<L extends string = string> {
  score: number;
  label: L;
  steps: ScoreStep[];
}

export interface ReportForScoring {
  sourceId: string;
  sourceName: string;
  tier: SourceTier;
  publisher: string;
  claims: ReportClaims;
}

/** Pesos de la regla de confianza. Se pueden ajustar sin tocar la lógica. */
export const CONFIDENCE_WEIGHTS = {
  base: { A: 70, B: 55, C: 40, D: 20 } as Record<SourceTier, number>,
  perIndependentSource: 8,
  maxCorroboration: 20,
  kev: 15,
  vendorAdvisory: 10,
  cvePublished: 5,
  onlyTierDCap: 35,
  contradiction: -15,
  rejected: 5,
  thresholds: { confirmed: 75, probable: 45 },
};

export type ConfidenceLabel = "confirmed" | "probable" | "unconfirmed";

const TIER_ORDER: SourceTier[] = ["A", "B", "C", "D"];
const clamp = (n: number, lo = 0, hi = 100) => Math.max(lo, Math.min(hi, Math.round(n)));

export function scoreConfidence(
  reports: ReportForScoring[],
  opts: { hasCve: boolean; isKev: boolean },
  w = CONFIDENCE_WEIGHTS,
): ScoreResult<ConfidenceLabel> {
  const steps: ScoreStep[] = [];
  if (reports.length === 0) return { score: 0, label: "unconfirmed", steps };

  const best = [...reports].sort((a, b) => TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier))[0]!;
  let score = w.base[best.tier];
  steps.push({ rule: "base_tier", delta: score, evidence: `${best.sourceName} (nivel ${best.tier})` });

  if (reports.some((r) => r.claims.rejected)) {
    steps.push({ rule: "rejected", delta: w.rejected - score, evidence: "CVE rechazado" });
    return { score: w.rejected, label: "unconfirmed", steps };
  }

  // Fuentes independientes: cada organización de nivel A/B cuenta; medios y señales (C/D) suman como mucho una,
  // porque suelen citar al mismo origen.
  const publishers = new Map<string, string>();
  const strong = new Set<string>();
  const weak = new Set<string>();
  for (const r of reports) {
    if (!publishers.has(r.publisher)) publishers.set(r.publisher, r.sourceName);
    (r.tier === "A" || r.tier === "B" ? strong : weak).add(r.publisher);
  }
  const extra = strong.size + Math.min(weak.size, 1) - 1;
  if (extra > 0) {
    const delta = Math.min(extra * w.perIndependentSource, w.maxCorroboration);
    score += delta;
    steps.push({ rule: "corroboration", delta, evidence: [...publishers.values()].join(", ") });
  }

  if (opts.isKev) {
    score += w.kev;
    steps.push({ rule: "kev", delta: w.kev, evidence: "CISA KEV" });
  }

  const vendor = reports.find((r) => r.claims.vendorAdvisory);
  if (vendor) {
    score += w.vendorAdvisory;
    steps.push({ rule: "vendor_advisory", delta: w.vendorAdvisory, evidence: vendor.sourceName });
  }

  if (opts.hasCve) {
    score += w.cvePublished;
    steps.push({ rule: "cve_published", delta: w.cvePublished });
  }

  const severities = reports
    .map((r) => r.claims.cvss31?.score ?? r.claims.cvss40?.score)
    .filter((s): s is number => s != null)
    .map((s) => SEVERITY_RANK[severityFromScore(s)]);
  if (severities.length > 1 && Math.max(...severities) - Math.min(...severities) > 1) {
    score += w.contradiction;
    steps.push({ rule: "contradiction", delta: w.contradiction, evidence: "severidades que no coinciden entre fuentes" });
  }

  // Solo fuentes de nivel D: siempre queda marcado (la interfaz lo muestra como señal temprana) y con tope.
  if (reports.length && reports.every((r) => r.tier === "D")) {
    const delta = Math.min(0, w.onlyTierDCap - score);
    steps.push({ rule: "only_tier_d", delta });
    score += delta;
  }

  score = clamp(score);
  const label: ConfidenceLabel =
    score >= w.thresholds.confirmed ? "confirmed" : score >= w.thresholds.probable ? "probable" : "unconfirmed";
  return { score, label, steps };
}

export interface PriorityInput {
  isKev: boolean;
  exploitedConfirmed: boolean;
  epssPercentile?: number | null;
  cvss?: number | null;
  attackVector?: string | null;
  privilegesRequired?: string | null;
  userInteraction?: string | null;
  hasPublicExploit: boolean;
}

export type PriorityBand = "P1" | "P2" | "P3" | "P4";

export const PRIORITY_WEIGHTS = {
  bands: { P1: [75, 100], P2: [50, 74], P3: [25, 49], P4: [0, 24] } as Record<PriorityBand, [number, number]>,
  within: { epss: 0.4, cvss: 0.3, exposure: 0.2, exploit: 0.1 },
  p2EpssPercentile: 0.95,
  p3EpssPercentile: 0.8,
};

/** Exposición 0-1: red + sin privilegios + sin interacción = 1. */
export function exposure(i: Pick<PriorityInput, "attackVector" | "privilegesRequired" | "userInteraction">): number {
  let e = 0;
  if (i.attackVector === "network") e += 0.5;
  else if (i.attackVector === "adjacent") e += 0.25;
  if (i.privilegesRequired === "none") e += 0.25;
  if (i.userInteraction === "none") e += 0.25;
  return e;
}

export function scorePriority(i: PriorityInput, w = PRIORITY_WEIGHTS): ScoreResult<PriorityBand> {
  const steps: ScoreStep[] = [];
  const pct = i.epssPercentile ?? 0;
  const cvss = i.cvss ?? 0;
  let band: PriorityBand;
  if (i.isKev || i.exploitedConfirmed) {
    band = "P1";
    steps.push({ rule: "band_p1", delta: 0, evidence: i.isKev ? "CISA KEV" : "explotación confirmada" });
  } else if (pct >= w.p2EpssPercentile || (cvss >= 9 && i.hasPublicExploit)) {
    band = "P2";
    steps.push({
      rule: "band_p2",
      delta: 0,
      evidence: pct >= w.p2EpssPercentile ? `EPSS percentil ${(pct * 100).toFixed(1)}` : `CVSS ${cvss} con exploit público`,
    });
  } else if (cvss >= 7 || pct >= w.p3EpssPercentile) {
    band = "P3";
    steps.push({ rule: "band_p3", delta: 0, evidence: cvss >= 7 ? `CVSS ${cvss}` : `EPSS percentil ${(pct * 100).toFixed(1)}` });
  } else {
    band = "P4";
    steps.push({ rule: "band_p4", delta: 0 });
  }

  const parts = {
    epss: pct,
    cvss: cvss / 10,
    exposure: exposure(i),
    exploit: i.hasPublicExploit ? 1 : 0,
  };
  const within =
    parts.epss * w.within.epss + parts.cvss * w.within.cvss + parts.exposure * w.within.exposure + parts.exploit * w.within.exploit;
  const [lo, hi] = w.bands[band];
  const score = Math.round(lo + within * (hi - lo));
  steps.push({ rule: "within_epss", delta: round1(parts.epss * w.within.epss * (hi - lo)), evidence: i.epssPercentile != null ? `percentil ${(pct * 100).toFixed(1)}` : "sin EPSS" });
  steps.push({ rule: "within_cvss", delta: round1(parts.cvss * w.within.cvss * (hi - lo)), evidence: i.cvss != null ? `CVSS ${cvss}` : "sin CVSS" });
  steps.push({ rule: "within_exposure", delta: round1(parts.exposure * w.within.exposure * (hi - lo)), evidence: [i.attackVector, i.privilegesRequired && `privilegios: ${i.privilegesRequired}`, i.userInteraction && `interacción: ${i.userInteraction}`].filter(Boolean).join(", ") || "desconocida" });
  steps.push({ rule: "within_exploit", delta: round1(parts.exploit * w.within.exploit * (hi - lo)) });
  return { score, label: band, steps };
}

const round1 = (n: number) => Math.round(n * 10) / 10;
