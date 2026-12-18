import "server-only";
import { cache } from "react";
import { prisma } from "@/lib/db";

const include = {
  identifiers: { select: { scheme: true, value: true } },
  reports: {
    select: { sourceId: true, externalId: true, publisher: true, url: true, title: true, publishedAt: true, modifiedAt: true, fetchedAt: true, source: { select: { name: true, tier: true } } },
    orderBy: { fetchedAt: "asc" as const },
  },
  affected: { select: { sourceId: true, vendor: true, product: true, cpe: true, ecosystem: true, packageName: true, purl: true, language: true, platforms: true, ranges: true, fixedVersions: true } },
  remediations: { select: { kind: true, text: true, fixedVersion: true, origin: true, sourceUrl: true, sourceId: true } },
  references: { select: { url: true, kind: true, sourceId: true }, orderBy: { kind: "asc" as const } },
  iocs: { select: { type: true, value: true, sourceId: true, firstSeen: true, lastSeen: true, confidence: true }, orderBy: [{ type: "asc" as const }, { value: "asc" as const }], take: 1000 },
  timeline: { select: { kind: true, at: true, sourceId: true, note: true }, orderBy: { at: "asc" as const } },
  cwes: { select: { cwe: { select: { id: true, name: true } } } },
  techniques: { select: { technique: { select: { id: true, name: true, tactic: true } } } },
  tags: { select: { kind: true, value: true } },
};

/** Ficha completa. Si la amenaza se unificó con otra, devuelve el slug vigente en `redirectTo`. */
export const getThreat = cache(async (slug: string) => {
  const threat = await prisma.threat.findUnique({ where: { slug }, include });
  if (!threat) return { threat: null, redirectTo: null };
  if (threat.mergedIntoId) {
    const target = await prisma.threat.findUnique({ where: { id: threat.mergedIntoId }, select: { slug: true } });
    return { threat: null, redirectTo: target?.slug ?? null };
  }
  return { threat, redirectTo: null };
});

export type ThreatDetail = NonNullable<Awaited<ReturnType<typeof getThreat>>["threat"]>;
