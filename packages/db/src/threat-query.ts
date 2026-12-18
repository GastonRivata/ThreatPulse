/**
 * Filtros de la URL → consultas sobre amenazas. Lo comparten el listado de la web
 * y el worker (reglas de alerta), así una regla coincide exactamente con lo que muestra el listado.
 */
import { cwesForOwasp, type Filters, type Sort } from "@threatpulse/core";
import { checkVersion, type VersionRange } from "@threatpulse/core";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";

export const PAGE_SIZE = 50;
/** Tope de candidatos cuando hay que filtrar en código (búsqueda libre o chequeo de versión). */
export const CANDIDATE_LIMIT = 5000;

const dayStart = (d: string) => new Date(`${d}T00:00:00.000Z`);
const dayEnd = (d: string) => new Date(`${d}T23:59:59.999Z`);

function range(from?: string, to?: string): Prisma.DateTimeNullableFilter | undefined {
  if (!from && !to) return undefined;
  return { ...(from ? { gte: dayStart(from) } : {}), ...(to ? { lte: dayEnd(to) } : {}) };
}

/** "79" o "cwe-79" → "CWE-79". */
export function normalizeCweId(v: string): string {
  const m = /^(?:cwe-)?(\d{1,5})$/i.exec(v.trim());
  return m ? `CWE-${m[1]}` : v.trim().toUpperCase();
}

const ci = (v: string) => ({ contains: v, mode: "insensitive" as const });

/**
 * Traduce los filtros de la URL a un `where` de Prisma.
 * `ids` restringe a un conjunto ya calculado (búsqueda libre / chequeo de versión).
 */
export function buildWhere(f: Filters, ids?: string[]): Prisma.ThreatWhereInput {
  const and: Prisma.ThreatWhereInput[] = [{ mergedIntoId: null }];

  if (f.rejected === "yes") and.push({ isRejected: true });
  else and.push({ isRejected: false });

  if (ids) and.push({ id: { in: ids } });

  // Producto / paquete: todas las condiciones de "afectados" deben cumplirse en un mismo producto.
  const affected: Prisma.AffectedProductWhereInput = {};
  if (f.lang?.length) affected.language = { in: f.lang.map((l) => l.toLowerCase()) };
  if (f.eco?.length) affected.ecosystem = { in: f.eco };
  if (f.pkg) affected.packageName = ci(f.pkg);
  if (f.vendor) affected.vendor = ci(f.vendor);
  if (f.product) affected.product = ci(f.product);
  if (f.platform?.length) affected.platforms = { hasSome: f.platform };
  if (Object.keys(affected).length) and.push({ affected: { some: affected } });

  if (f.type?.length) and.push({ type: { in: f.type } });
  if (f.sev?.length) and.push({ severity: { in: f.sev } });

  if (f.cvssMin !== undefined || f.cvssMax !== undefined) {
    const score = { ...(f.cvssMin !== undefined ? { gte: f.cvssMin } : {}), ...(f.cvssMax !== undefined ? { lte: f.cvssMax } : {}) };
    // CVSS 3.1 cuando existe; si no, CVSS 4.0.
    and.push({ OR: [{ cvss31Score: score }, { cvss31Score: null, cvss40Score: score }] });
  }
  if (f.epssMin !== undefined || f.epssMax !== undefined) {
    and.push({
      epssScore: {
        ...(f.epssMin !== undefined ? { gte: f.epssMin / 100 } : {}),
        ...(f.epssMax !== undefined ? { lte: f.epssMax / 100 } : {}),
      },
    });
  }
  if (f.prio?.length) and.push({ priorityBand: { in: f.prio } });
  if (f.kev) and.push({ isKev: f.kev === "yes" });
  // "Explotada": figura en KEV o hay exploit público conocido.
  if (f.exploit === "yes") and.push({ OR: [{ isKev: true }, { hasPublicExploit: true }] });
  if (f.exploit === "no") and.push({ isKev: false, hasPublicExploit: false });
  if (f.patch) and.push({ hasPatch: f.patch === "yes" });

  if (f.cwe?.length) and.push({ cwes: { some: { cweId: { in: f.cwe.map(normalizeCweId) } } } });
  if (f.owasp?.length) {
    const mapped = f.owasp.flatMap((o) => cwesForOwasp(o.toUpperCase().slice(0, 3)));
    and.push({ cwes: { some: { cweId: { in: mapped.length ? mapped : ["__none__"] } } } });
  }

  if (f.av?.length) and.push({ attackVector: { in: f.av } });
  if (f.auth === "none") and.push({ privilegesRequired: "none" });
  if (f.auth === "required") and.push({ privilegesRequired: { in: ["low", "high"] } });
  if (f.ui === "none") and.push({ userInteraction: "none" });
  if (f.ui === "required") and.push({ userInteraction: { in: ["required", "passive", "active"] } });

  if (f.attack?.length) and.push({ techniques: { some: { techniqueId: { in: f.attack.map((t) => t.toUpperCase()) } } } });
  if (f.actor) and.push({ tags: { some: { kind: "actor", OR: [{ value: ci(f.actor) }, { aliases: { has: f.actor } }] } } });
  if (f.family) and.push({ tags: { some: { kind: "family", OR: [{ value: ci(f.family) }, { aliases: { has: f.family } }] } } });
  if (f.sector?.length) and.push({ tags: { some: { kind: "sector", value: { in: f.sector } } } });
  if (f.region?.length) and.push({ tags: { some: { kind: "region", value: { in: f.region } } } });

  if (f.source?.length) and.push({ reports: { some: { sourceId: { in: f.source } } } });
  if (f.tier?.length) and.push({ reports: { some: { source: { tier: { in: f.tier } } } } });
  if (f.confMin !== undefined) and.push({ confidenceScore: { gte: f.confMin } });

  const pub = range(f.pubFrom, f.pubTo);
  if (pub) and.push({ publishedAt: pub });
  const upd = range(f.updFrom, f.updTo);
  if (upd) and.push({ modifiedAt: upd });
  const seen = range(f.seenFrom, f.seenTo);
  if (seen) and.push({ firstSeenAt: seen as Prisma.DateTimeFilter });

  return { AND: and };
}

const desc = (field: keyof Prisma.ThreatOrderByWithRelationInput) =>
  ({ [field]: { sort: "desc", nulls: "last" } }) as Prisma.ThreatOrderByWithRelationInput;

export function buildOrderBy(sort: Sort | undefined): Prisma.ThreatOrderByWithRelationInput[] {
  switch (sort ?? "priority") {
    case "recent":
      return [desc("publishedAt"), { firstSeenAt: "desc" }, { id: "asc" }];
    case "cvss":
      return [desc("cvss31Score"), desc("cvss40Score"), { priorityScore: "desc" }, { id: "asc" }];
    case "epss":
      return [desc("epssScore"), { priorityScore: "desc" }, { id: "asc" }];
    case "confidence":
      return [{ confidenceScore: "desc" }, { priorityScore: "desc" }, { id: "asc" }];
    case "sources":
      return [{ sourceCount: "desc" }, { priorityScore: "desc" }, { id: "asc" }];
    case "updated":
      return [{ updatedAt: "desc" }, { id: "asc" }];
    case "priority":
    default:
      return [{ priorityScore: "desc" }, desc("publishedAt"), { id: "asc" }];
  }
}


/**
 * Convierte texto libre en una consulta tsquery con prefijos: "log4j rce" → "log4j:* & rce:*".
 * Solo deja letras, números, punto, guion y guion bajo: el resto se descarta.
 */
export function toPrefixTsQuery(q: string): string | null {
  const terms = q
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.replace(/[^\p{L}\p{N}._-]/gu, ""))
    .filter((t) => t.length > 0)
    .slice(0, 8);
  return terms.length ? terms.map((t) => `${t}:*`).join(" & ") : null;
}

/** Amenazas que coinciden con la búsqueda libre: texto completo, identificadores exactos e IoCs. */
export async function searchIds(prisma: PrismaClient, q: string): Promise<string[]> {
  const tsq = toPrefixTsQuery(q);
  const exact = q.trim().toUpperCase();
  const rows = await prisma.$queryRaw<{ id: string }[]>`
    SELECT id FROM (
      SELECT t.id, ts_rank(t.search_vector, to_tsquery('simple', ${tsq ?? ""})) + 10 AS rank
        FROM threat t WHERE ${tsq !== null} AND t.search_vector @@ to_tsquery('simple', ${tsq ?? ""})
      UNION ALL
      SELECT i.threat_id, 100 FROM threat_identifier i WHERE upper(i.value) = ${exact}
      UNION ALL
      SELECT o.threat_id, 50 FROM ioc o WHERE o.threat_id IS NOT NULL AND lower(o.value) = lower(${q.trim()})
    ) m
    GROUP BY id ORDER BY max(rank) DESC LIMIT ${CANDIDATE_LIMIT}`;
  return rows.map((r) => r.id);
}

export interface VersionMatch {
  fixedIn?: string;
  approximate: boolean;
}

/**
 * Pasos de los filtros que no se expresan en un `where`: búsqueda libre y chequeo de versión
 * (se evalúa en código con las reglas de cada ecosistema). Devuelve el conjunto de ids al que
 * hay que restringir (o undefined si no hace falta) y, con versión, la versión corregida por amenaza.
 */
export async function prefilterIds(
  prisma: PrismaClient,
  f: Filters,
  restrictTo?: string[],
): Promise<{ ids?: string[]; versionMatches?: Map<string, VersionMatch> }> {
  let ids = restrictTo;
  if (f.q) {
    const found = await searchIds(prisma, f.q);
    ids = ids ? found.filter((id) => ids!.includes(id)) : found;
  }
  if (!(f.version && f.pkg)) return { ids };
  const candidates = await prisma.threat.findMany({
    where: buildWhere(f, ids),
    select: { id: true, affected: { where: { packageName: { equals: f.pkg, mode: "insensitive" } }, select: { ecosystem: true, ranges: true, fixedVersions: true } } },
    take: CANDIDATE_LIMIT,
  });
  const versionMatches = new Map<string, VersionMatch>();
  for (const c of candidates) {
    const res = checkVersion(f.version, c.affected.map((a) => ({ ecosystem: a.ecosystem, ranges: (a.ranges as VersionRange[] | null) ?? [], fixedVersions: a.fixedVersions })));
    if (res.status === "affected") versionMatches.set(c.id, { fixedIn: res.fixedIn, approximate: res.approximate });
  }
  return { ids: [...versionMatches.keys()], versionMatches };
}

/** De un conjunto de amenazas, las que cumplen los filtros (para reglas de alerta). */
export async function threatsMatching(prisma: PrismaClient, f: Filters, threatIds: string[]): Promise<string[]> {
  if (!threatIds.length) return [];
  const { ids } = await prefilterIds(prisma, f, threatIds);
  const rows = await prisma.threat.findMany({ where: buildWhere(f, ids ?? threatIds), select: { id: true } });
  return rows.map((r) => r.id);
}
