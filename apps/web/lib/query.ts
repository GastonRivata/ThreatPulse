import { cwesForOwasp, type Filters, type Sort } from "@threatpulse/core";
import type { Prisma } from "@threatpulse/db";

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
