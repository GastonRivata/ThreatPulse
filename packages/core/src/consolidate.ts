import { parseCvssVector, severityFromScore } from "./cvss.js";
import { scoreConfidence, scorePriority, type ReportForScoring, type ScoreResult, type PriorityBand, type ConfidenceLabel } from "./scoring.js";
import type { Cvss, Identifier, ReportClaims, Severity, SourceTier, ThreatType } from "./types.js";

export interface ConsolidationReport extends ReportForScoring {
  title: string;
  description?: string | null;
  excerpt?: string | null;
  publishedAt?: Date | null;
  modifiedAt?: Date | null;
  fetchedAt: Date;
  threatType: ThreatType;
  claims: ReportClaims;
}

export interface ConsolidationInput {
  identifiers: Identifier[];
  reports: ConsolidationReport[];
  epss?: { score: number; percentile: number; date: Date } | null;
  hasFixedVersion: boolean;
  hasPatchReference: boolean;
  hasExploitReference: boolean;
}

export interface TimelineInput {
  kind: "first_signal" | "published" | "vendor_advisory" | "patch_released" | "poc_public" | "kev_added" | "epss_jump" | "rejected";
  at: Date;
  sourceId: string | null;
  note?: string;
}

export interface Consolidated {
  type: ThreatType;
  title: string;
  summaryTechnical: string | null;
  severity: Severity;
  cvss31: Cvss | null;
  cvss40: Cvss | null;
  attackVector: string | null;
  privilegesRequired: string | null;
  userInteraction: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  epssDate: Date | null;
  isKev: boolean;
  kevAddedAt: Date | null;
  kevDueDate: Date | null;
  kevRansomware: boolean;
  kevRequiredAction: string | null;
  hasPublicExploit: boolean;
  hasPatch: boolean;
  isRejected: boolean;
  publishedAt: Date | null;
  modifiedAt: Date | null;
  firstSeenAt: Date;
  sourceCount: number;
  confidence: ScoreResult<ConfidenceLabel>;
  priority: ScoreResult<PriorityBand>;
  timeline: TimelineInput[];
}

/** Orden de preferencia de fuentes para cada campo (las demás van después, por nivel). */
const TITLE_PREF = ["cisa-kev", "ghsa", "cve-org", "osv", "nvd"];
const DESCRIPTION_PREF = ["nvd", "cve-org", "ghsa", "osv"];
const CVSS_PREF = ["nvd", "cve-org", "ghsa", "osv"];
const TIER_ORDER: SourceTier[] = ["A", "B", "C", "D"];

function byPreference<T extends { sourceId: string; tier: SourceTier }>(items: T[], pref: string[]): T[] {
  const rank = (s: string) => {
    const i = pref.indexOf(s);
    return i === -1 ? pref.length : i;
  };
  return [...items].sort((a, b) => rank(a.sourceId) - rank(b.sourceId) || TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier));
}

const minDate = (ds: (Date | null | undefined)[]) => {
  const valid = ds.filter((d): d is Date => d instanceof Date && !Number.isNaN(d.getTime()));
  return valid.length ? new Date(Math.min(...valid.map((d) => d.getTime()))) : null;
};
const maxDate = (ds: (Date | null | undefined)[]) => {
  const valid = ds.filter((d): d is Date => d instanceof Date && !Number.isNaN(d.getTime()));
  return valid.length ? new Date(Math.max(...valid.map((d) => d.getTime()))) : null;
};
const asDate = (s?: string) => (s ? new Date(`${s.slice(0, 10)}T00:00:00Z`) : null);

export function consolidate(input: ConsolidationInput): Consolidated {
  const { reports } = input;
  if (reports.length === 0) throw new Error("consolidate() necesita al menos un reporte");

  const titled = byPreference(reports, TITLE_PREF).find((r) => r.title.trim().length > 0)!;
  const described = byPreference(reports, DESCRIPTION_PREF).find((r) => r.description?.trim());

  const cvssOrdered = byPreference(reports, CVSS_PREF);
  const cvss31 = cvssOrdered.find((r) => r.claims.cvss31)?.claims.cvss31 ?? null;
  const cvss40 = cvssOrdered.find((r) => r.claims.cvss40)?.claims.cvss40 ?? null;
  const metrics = parseCvssVector((cvss31 ?? cvss40)?.vector ?? "");

  let severity: Severity = severityFromScore(cvss31?.score ?? cvss40?.score);
  if (severity === "unknown") {
    severity = byPreference(reports, CVSS_PREF).map((r) => r.claims.severity).find((s) => s && s !== "unknown") ?? "unknown";
  }

  const kevReport = reports.find((r) => r.claims.kev);
  const kev = kevReport?.claims.kev;
  const isKev = Boolean(kev);
  const isRejected = reports.some((r) => r.claims.rejected);
  const exploitedConfirmed = reports.some((r) => r.claims.exploited && r.tier === "A");
  const hasPublicExploit = input.hasExploitReference || reports.some((r) => r.claims.publicExploit);
  const hasPatch = input.hasFixedVersion || input.hasPatchReference || reports.some((r) => r.claims.patchAvailable);

  const hasCve = input.identifiers.some((i) => i.scheme === "CVE");
  const confidence = scoreConfidence(reports, { hasCve, isKev });
  const priority = scorePriority({
    isKev,
    exploitedConfirmed,
    epssPercentile: input.epss?.percentile,
    cvss: cvss31?.score ?? cvss40?.score,
    attackVector: metrics.attackVector,
    privilegesRequired: metrics.privilegesRequired,
    userInteraction: metrics.userInteraction,
    hasPublicExploit,
  });
  if (isRejected) {
    priority.score = 0;
    priority.label = "P4";
    priority.steps.push({ rule: "rejected", delta: 0 });
  }

  // Tipo: si alguna fuente habla de ransomware o malware lo respetamos; si no, el más frecuente.
  const type: ThreatType = reports.some((r) => r.threatType === "ransomware")
    ? "ransomware"
    : (mode(reports.map((r) => r.threatType)) ?? "vulnerability");

  const publishedAt = minDate(reports.map((r) => r.publishedAt));
  const modifiedAt = maxDate(reports.map((r) => r.modifiedAt ?? r.publishedAt));
  const firstSeenAt = minDate([...reports.map((r) => r.publishedAt), ...reports.map((r) => r.fetchedAt)]) ?? new Date();

  const timeline: TimelineInput[] = [];
  const earliest = [...reports]
    .map((r) => ({ r, at: minDate([r.publishedAt, r.fetchedAt])! }))
    .sort((a, b) => a.at.getTime() - b.at.getTime())[0];
  if (earliest) timeline.push({ kind: "first_signal", at: earliest.at, sourceId: earliest.r.sourceId });
  for (const r of reports) {
    if (r.publishedAt && r.tier === "A") timeline.push({ kind: "published", at: r.publishedAt, sourceId: r.sourceId });
    if (r.claims.vendorAdvisory && r.publishedAt) timeline.push({ kind: "vendor_advisory", at: r.publishedAt, sourceId: r.sourceId });
    if (r.claims.patchAvailable && r.publishedAt) timeline.push({ kind: "patch_released", at: r.publishedAt, sourceId: r.sourceId });
    if ((r.claims.publicExploit || r.claims.unverifiedPoc) && (r.publishedAt ?? r.fetchedAt))
      timeline.push({ kind: "poc_public", at: r.publishedAt ?? r.fetchedAt, sourceId: r.sourceId, note: r.claims.unverifiedPoc ? "unverified" : undefined });
    if (r.claims.rejected && (r.modifiedAt ?? r.publishedAt)) timeline.push({ kind: "rejected", at: (r.modifiedAt ?? r.publishedAt)!, sourceId: r.sourceId });
  }
  if (kev && kevReport) {
    const at = asDate(kev.addedAt);
    if (at) timeline.push({ kind: "kev_added", at, sourceId: kevReport.sourceId, note: kev.dueDate ? `Fecha límite CISA: ${kev.dueDate}` : undefined });
  }

  return {
    type,
    title: titled.title.trim(),
    summaryTechnical: described?.description?.trim() ?? null,
    severity,
    cvss31,
    cvss40,
    attackVector: metrics.attackVector ?? null,
    privilegesRequired: metrics.privilegesRequired ?? null,
    userInteraction: metrics.userInteraction ?? null,
    epssScore: input.epss?.score ?? null,
    epssPercentile: input.epss?.percentile ?? null,
    epssDate: input.epss?.date ?? null,
    isKev,
    kevAddedAt: asDate(kev?.addedAt),
    kevDueDate: asDate(kev?.dueDate),
    kevRansomware: kev?.ransomware ?? false,
    kevRequiredAction: kev?.requiredAction ?? null,
    hasPublicExploit,
    hasPatch,
    isRejected,
    publishedAt,
    modifiedAt,
    firstSeenAt,
    sourceCount: new Set(reports.map((r) => r.sourceId)).size,
    confidence,
    priority,
    timeline,
  };
}

function mode<T>(xs: T[]): T | undefined {
  const counts = new Map<T, number>();
  for (const x of xs) counts.set(x, (counts.get(x) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
}
