export const THREAT_TYPES = [
  "vulnerability",
  "exploit",
  "malware",
  "ransomware",
  "campaign",
  "phishing",
  "data_breach",
  "ioc_batch",
] as const;
export type ThreatType = (typeof THREAT_TYPES)[number];

export const SEVERITIES = ["none", "low", "medium", "high", "critical", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

export type SourceTier = "A" | "B" | "C" | "D";

export type ReferenceKind =
  | "advisory"
  | "patch"
  | "exploit"
  | "writeup"
  | "detection_rule"
  | "vendor"
  | "other";

export type RemediationKind = "upgrade" | "mitigation" | "workaround" | "config" | "verify" | "detection";

export interface SourceMeta {
  /** Identificador estable, p. ej. "nvd". */
  id: string;
  name: string;
  homepage: string;
  termsUrl?: string;
  kind: "api" | "json" | "csv" | "rss" | "csaf";
  tier: SourceTier;
  /** Punto de partida del puntaje de confianza (0-100). */
  baseTrust: number;
  /** Organización que publica; dos fuentes con el mismo publisher no cuentan como independientes. */
  publisher: string;
  /** Intervalo entre corridas: "15m", "2h", "1d". */
  every: string;
  rateLimit: { max: number; perMs: number };
  /** Límite alternativo cuando la clave opcional está configurada. */
  rateLimitWithKey?: { max: number; perMs: number };
  /** Variable de entorno con la clave, si la fuente la usa. */
  apiKeyEnv?: string;
  /** Si es true, la fuente no corre sin la clave. */
  requiresKey?: boolean;
  /** Texto de atribución que exige la fuente al publicar sus datos. */
  attribution?: string;
}

export interface Cvss {
  score: number;
  vector: string;
  /** Quién calculó el puntaje: "nvd", el CNA, un ADP, etc. */
  by?: string;
}

export interface AffectedInput {
  vendor?: string;
  product?: string;
  cpe?: string;
  ecosystem?: string;
  packageName?: string;
  purl?: string;
  /** Rangos al estilo OSV. */
  ranges?: VersionRange[];
  /** Versiones puntuales afectadas, si la fuente las enumera. */
  versions?: string[];
  fixedVersions?: string[];
}

export interface VersionRange {
  type: "SEMVER" | "ECOSYSTEM" | "GIT" | "CPE";
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
  /** Expresión textual tal como la publica la fuente (p. ej. ">= 1.0, < 1.2.3" en GHSA). */
  expression?: string;
}

export interface ReportClaims {
  severity?: Severity;
  cvss31?: Cvss;
  cvss40?: Cvss;
  exploited?: boolean;
  publicExploit?: boolean;
  patchAvailable?: boolean;
  vendorAdvisory?: boolean;
  rejected?: boolean;
  kev?: {
    addedAt: string;
    dueDate?: string;
    ransomware: boolean;
    requiredAction?: string;
    vendor?: string;
    product?: string;
    notes?: string;
  };
  cwes?: string[];
  /** Cualquier otro dato específico de la fuente, para mostrar tal cual. */
  extra?: Record<string, unknown>;
}

/** Salida común de todos los conectores. */
export interface NormalizedReport {
  externalId: string;
  /** Organización que publicó este reporte, si difiere de la de la fuente (OSV agrega bases de otros). */
  publisher?: string;
  url?: string;
  title: string;
  /** Resumen breve propio (para medios) o descripción oficial truncada. */
  excerpt?: string;
  /** Descripción técnica completa, solo para fuentes oficiales. */
  description?: string;
  publishedAt?: Date;
  modifiedAt?: Date;
  threatType: ThreatType;
  /** El primero es el preferido para el slug. */
  identifiers: Identifier[];
  claims: ReportClaims;
  affected?: AffectedInput[];
  references?: { url: string; kind: ReferenceKind }[];
  remediations?: { kind: RemediationKind; text: string; fixedVersion?: string; sourceUrl?: string }[];
}

export interface Identifier {
  scheme: string;
  value: string;
}

export interface EpssInput {
  cve: string;
  score: number;
  percentile: number;
  date: string;
}
