import { z } from "zod";
import { THREAT_TYPES } from "./types.js";

/**
 * Filtros de búsqueda. Es el mismo objeto en la URL (para compartir búsquedas),
 * en la API pública, en las vistas guardadas y en las reglas de alerta.
 */
const list = z
  .union([z.string(), z.array(z.string())])
  .transform((v) => (Array.isArray(v) ? v : v.split(",")).map((s) => s.trim()).filter(Boolean))
  .pipe(z.array(z.string().max(100)).max(50));
const num = (min: number, max: number) => z.coerce.number().min(min).max(max);
const day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const yesNo = z.enum(["yes", "no"]);

export const SORTS = ["recent", "priority", "cvss", "epss", "confidence", "sources", "updated"] as const;
export type Sort = (typeof SORTS)[number];

export const PLATFORMS = ["windows", "linux", "macos", "android", "ios", "cloud", "containers", "iot", "ics", "network"] as const;
export const SEVERITY_FILTERS = ["critical", "high", "medium", "low", "unknown"] as const;
export const PRIORITY_BANDS = ["P1", "P2", "P3", "P4"] as const;
export const ATTACK_VECTORS = ["network", "adjacent", "local", "physical"] as const;
export const SOURCE_TIERS = ["A", "B", "C", "D"] as const;

export const filtersSchema = z.object({
  q: z.string().trim().max(200).optional(),
  lang: list.optional(),
  eco: list.optional(),
  pkg: z.string().trim().max(200).optional(),
  version: z.string().trim().max(100).optional(),
  vendor: z.string().trim().max(100).optional(),
  product: z.string().trim().max(100).optional(),
  platform: list.optional(),
  type: list.pipe(z.array(z.enum(THREAT_TYPES))).optional(),
  sev: list.pipe(z.array(z.enum(SEVERITY_FILTERS))).optional(),
  cvssMin: num(0, 10).optional(),
  cvssMax: num(0, 10).optional(),
  /** EPSS en porcentaje (0-100) de probabilidad de explotación. */
  epssMin: num(0, 100).optional(),
  epssMax: num(0, 100).optional(),
  prio: list.pipe(z.array(z.enum(PRIORITY_BANDS))).optional(),
  kev: yesNo.optional(),
  exploit: yesNo.optional(),
  patch: yesNo.optional(),
  cwe: list.optional(),
  owasp: list.optional(),
  av: list.pipe(z.array(z.enum(ATTACK_VECTORS))).optional(),
  /** "none": no requiere privilegios; "required": requiere autenticación. */
  auth: z.enum(["none", "required"]).optional(),
  ui: z.enum(["none", "required"]).optional(),
  attack: list.optional(),
  actor: z.string().trim().max(100).optional(),
  family: z.string().trim().max(100).optional(),
  sector: list.optional(),
  region: list.optional(),
  source: list.optional(),
  tier: list.pipe(z.array(z.enum(SOURCE_TIERS))).optional(),
  confMin: num(0, 100).optional(),
  pubFrom: day.optional(),
  pubTo: day.optional(),
  updFrom: day.optional(),
  updTo: day.optional(),
  seenFrom: day.optional(),
  seenTo: day.optional(),
  rejected: yesNo.optional(),
  sort: z.enum(SORTS).optional(),
  page: z.coerce.number().int().min(1).max(500).optional(),
});

export type Filters = z.infer<typeof filtersSchema>;
export type FilterKey = keyof Filters;

type ParamsLike = URLSearchParams | Record<string, string | string[] | undefined>;

/**
 * Lee filtros desde la URL. Los parámetros inválidos se ignoran de a uno
 * (no invalidan toda la búsqueda), y se informan en `invalid`.
 */
export function parseFilters(params: ParamsLike): { filters: Filters; invalid: string[] } {
  const raw: Record<string, string | string[]> = {};
  if (params instanceof URLSearchParams) {
    for (const key of new Set(params.keys())) {
      const all = params.getAll(key);
      raw[key] = all.length > 1 ? all : all[0]!;
    }
  } else {
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") raw[k] = v;
  }
  const filters: Record<string, unknown> = {};
  const invalid: string[] = [];
  const shape = filtersSchema.shape as Record<string, z.ZodType>;
  for (const [k, v] of Object.entries(raw)) {
    const field = shape[k];
    if (!field) continue;
    if (v === "" || (Array.isArray(v) && v.length === 0)) continue;
    const r = field.safeParse(v);
    if (r.success && r.data !== undefined && !(Array.isArray(r.data) && r.data.length === 0)) filters[k] = r.data;
    else if (!r.success) invalid.push(k);
  }
  return { filters: filters as Filters, invalid };
}

/** Serializa filtros a query string estable (orden de claves fijo, listas con coma). */
export function serializeFilters(f: Filters): string {
  const sp = new URLSearchParams();
  for (const key of Object.keys(filtersSchema.shape) as FilterKey[]) {
    const v = f[key];
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) {
      if (v.length) sp.set(key, v.join(","));
    } else sp.set(key, String(v));
  }
  return sp.toString();
}

/** Devuelve una copia con un filtro cambiado (y la página reiniciada). */
export function withFilter<K extends FilterKey>(f: Filters, key: K, value: Filters[K] | undefined): Filters {
  const next = { ...f, page: undefined } as Filters;
  if (value === undefined || (Array.isArray(value) && value.length === 0)) delete next[key];
  else next[key] = value;
  return next;
}

export function countActiveFilters(f: Filters): number {
  return (Object.keys(f) as FilterKey[]).filter((k) => k !== "sort" && k !== "page" && f[k] !== undefined).length;
}
