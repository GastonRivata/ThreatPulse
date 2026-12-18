import { checkVersion, packageKey, type VersionRange } from "@threatpulse/core";
import type { PrismaClient } from "./generated/prisma/client.js";

export interface WatchItemLike {
  ecosystem: string;
  packageName: string;
  version: string | null;
}

export interface WatchMatch {
  threatId: string;
  ecosystem: string;
  packageName: string;
  /** Versión de la watchlist (si estaba fijada). */
  version: string | null;
  /** affected: la versión está en un rango afectado. unknown: la watchlist no fija versión o la fuente no da rangos. */
  status: "affected" | "unknown";
  fixedIn?: string;
}

/**
 * Amenazas que afectan paquetes de una watchlist. Con versión fijada se usa el verificador de versiones
 * de cada ecosistema; las amenazas que no la afectan se descartan. Sin versión, se avisa como "a revisar".
 */
export async function watchlistMatches(prisma: PrismaClient, items: WatchItemLike[], opts: { threatIds?: string[] } = {}): Promise<WatchMatch[]> {
  if (!items.length || opts.threatIds?.length === 0) return [];
  const byKey = new Map(items.map((i) => [`${i.ecosystem}|${packageKey(i.ecosystem, i.packageName)}`, i]));
  const ecosystems = [...new Set(items.map((i) => i.ecosystem))];
  const keys = [...new Set(items.map((i) => packageKey(i.ecosystem, i.packageName)))];
  const threatFilter = opts.threatIds ?? null;

  const rows = await prisma.$queryRaw<{ threat_id: string; ecosystem: string; key: string; ranges: unknown; fixed_versions: string[] }[]>`
    SELECT a.threat_id, a.ecosystem, k.key, a.ranges, a.fixed_versions
    FROM affected_product a
    JOIN threat t ON t.id = a.threat_id AND t.merged_into_id IS NULL AND NOT t.is_rejected
    CROSS JOIN LATERAL (
      SELECT CASE WHEN a.ecosystem = 'PyPI' THEN lower(regexp_replace(a.package_name, '[-_.]+', '-', 'g'))
                  WHEN a.ecosystem = 'Go' THEN a.package_name
                  ELSE lower(a.package_name) END AS key
    ) k
    WHERE a.ecosystem = ANY(${ecosystems}) AND a.package_name IS NOT NULL AND k.key = ANY(${keys})
      AND (${threatFilter}::uuid[] IS NULL OR a.threat_id = ANY(${threatFilter}::uuid[]))`;

  // Varias filas por amenaza y paquete (una por fuente): se evalúan juntas.
  const grouped = new Map<string, { item: WatchItemLike; threatId: string; entries: { ecosystem: string; ranges: VersionRange[]; fixedVersions: string[] }[] }>();
  for (const r of rows) {
    const item = byKey.get(`${r.ecosystem}|${r.key}`);
    if (!item) continue;
    const id = `${r.threat_id}|${r.ecosystem}|${r.key}`;
    const g = grouped.get(id) ?? { item, threatId: r.threat_id, entries: [] };
    g.entries.push({ ecosystem: r.ecosystem, ranges: (r.ranges as VersionRange[] | null) ?? [], fixedVersions: r.fixed_versions ?? [] });
    grouped.set(id, g);
  }

  const out: WatchMatch[] = [];
  for (const g of grouped.values()) {
    const base = { threatId: g.threatId, ecosystem: g.item.ecosystem, packageName: g.item.packageName, version: g.item.version };
    if (!g.item.version) {
      out.push({ ...base, status: "unknown" });
      continue;
    }
    const res = checkVersion(g.item.version, g.entries);
    if (res.status === "affected") out.push({ ...base, status: "affected", fixedIn: res.fixedIn });
    else if (res.status === "unknown") out.push({ ...base, status: "unknown" });
  }
  return out;
}
