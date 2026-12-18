import { createHash } from "node:crypto";
import {
  allMappedCwes,
  cweName,
  owaspForCwe,
  consolidate,
  normalizeEcosystem,
  platformsFrom,
  primaryLanguage,
  slugFor,
  sortIdentifiers,
  type EpssInput,
  type NormalizedReport,
  type SourceMeta,
} from "@threatpulse/core";
import { Prisma, type PrismaClient } from "@threatpulse/db";

export type IngestOutcome = "created" | "updated" | "unchanged";

export interface IngestResult {
  outcome: IngestOutcome;
  threatId: string;
  /** La amenaza es nueva para la plataforma (no existía con ningún identificador). */
  isNewThreat: boolean;
}

type Tx = Prisma.TransactionClient;

export function contentHash(report: NormalizedReport): string {
  return createHash("sha256").update(JSON.stringify(report)).digest("hex");
}

const keyOf = (o: unknown) => createHash("sha1").update(JSON.stringify(o)).digest("hex").slice(0, 16);

/**
 * Guarda un reporte de una fuente y lo correlaciona con la amenaza que corresponda:
 * por cualquiera de sus identificadores (CVE, GHSA, PYSEC…). Si los identificadores
 * apuntan a varias amenazas, las fusiona en la más antigua.
 */
export async function ingestReport(prisma: PrismaClient, meta: SourceMeta, report: NormalizedReport, opts: { additive?: boolean } = {}): Promise<IngestResult> {
  const ids = sortIdentifiers(report.identifiers);
  if (ids.length === 0) throw new Error(`Reporte ${report.externalId} sin identificadores`);
  const hash = contentHash(report);

  return prisma.$transaction(
    async (tx) => {
      const existing = await tx.threatIdentifier.findMany({
        where: { OR: ids.map((i) => ({ scheme: i.scheme, value: i.value })) },
        select: { threatId: true, threat: { select: { id: true, createdAt: true, mergedIntoId: true } } },
      });
      const threatIds = [...new Set(existing.map((e) => e.threat.mergedIntoId ?? e.threatId))];

      let threatId: string;
      let isNewThreat = false;
      // Sin identificadores conocidos: se busca una amenaza que comparta IoCs con este reporte.
      const viaIoc = threatIds.length === 0 ? await threatSharingIocs(tx, meta.id, report) : null;
      if (viaIoc) threatIds.push(viaIoc);
      if (threatIds.length === 0) {
        threatId = await createThreat(tx, report, ids[0]!);
        isNewThreat = true;
      } else {
        const threats = await tx.threat.findMany({ where: { id: { in: threatIds } }, select: { id: true, createdAt: true }, orderBy: { createdAt: "asc" } });
        threatId = threats[0]!.id;
        for (const other of threats.slice(1)) await mergeThreats(tx, threatId, other.id, `identificadores compartidos: ${ids.map((i) => i.value).join(", ")}`);
      }

      await tx.threatIdentifier.createMany({ data: ids.map((i) => ({ threatId, scheme: i.scheme, value: i.value })), skipDuplicates: true });

      const prev = await tx.sourceReport.findUnique({ where: { sourceId_externalId: { sourceId: meta.id, externalId: report.externalId } }, select: { id: true, contentHash: true, threatId: true } });
      if (prev && prev.contentHash === hash && prev.threatId === threatId) return { outcome: "unchanged", threatId, isNewThreat: false };

      const data = {
        threatId,
        publisher: report.publisher ?? meta.publisher,
        url: report.url ?? null,
        title: report.title.slice(0, 500),
        excerpt: report.excerpt?.slice(0, 500) ?? null,
        publishedAt: report.publishedAt ?? null,
        modifiedAt: report.modifiedAt ?? null,
        fetchedAt: new Date(),
        contentHash: hash,
        // JSON limpio (sin undefined); la descripción completa se guarda acá para la consolidación.
        claims: JSON.parse(
          JSON.stringify({ ...report.claims, threatType: report.threatType, description: report.description?.slice(0, 20_000) }),
        ) as Prisma.InputJsonValue,
      };
      await tx.sourceReport.upsert({
        where: { sourceId_externalId: { sourceId: meta.id, externalId: report.externalId } },
        create: { sourceId: meta.id, externalId: report.externalId, ...data },
        update: data,
      });

      await replaceDetails(tx, threatId, meta.id, report, { additive: Boolean(opts.additive) });
      await tx.threat.update({ where: { id: threatId }, data: { needsRescore: true } });
      return { outcome: prev ? "updated" : "created", threatId, isNewThreat };
    },
    { timeout: 30_000 },
  );
}

/**
 * Punto de entrada de la ingesta.
 * - Con menciones (notas, blogs, avisos que cubren varios CVEs): el reporte se cuelga de cada CVE mencionado,
 *   sin fusionar esos CVEs entre sí. Con `attachOnly`, solo de los que ya existen.
 * - Sin CVE: se guarda con su propio identificador y, si la amenaza es nueva, se buscan parecidas
 *   para revisión manual.
 */
export async function ingest(prisma: PrismaClient, meta: SourceMeta, report: NormalizedReport): Promise<IngestResult[]> {
  const mentions = [...new Set(report.mentions ?? [])].slice(0, 25);
  if (mentions.length) {
    const out: IngestResult[] = [];
    for (const cve of mentions) {
      if (report.attachOnly) {
        const known = await prisma.threatIdentifier.findUnique({ where: { scheme_value: { scheme: "CVE", value: cve } }, select: { threatId: true } });
        if (!known) continue;
      }
      const { mentions: _m, attachOnly: _a, ...rest } = report;
      out.push(await ingestReport(prisma, meta, { ...rest, externalId: `${report.externalId}#${cve}`.slice(0, 500), identifiers: [{ scheme: "CVE", value: cve }] }, { additive: true }));
    }
    return out;
  }
  if (report.attachOnly) return [];
  const res = await ingestReport(prisma, meta, report);
  if (res.isNewThreat && !report.identifiers.some((i) => i.scheme === "CVE")) await flagSimilar(prisma, res.threatId);
  return [res];
}

/** Umbral de similitud de títulos (pg_trgm) para proponer una fusión a revisión manual. */
export const SIMILARITY_THRESHOLD = 0.55;

/** Propone (no ejecuta) fusiones con amenazas recientes sin CVE de título parecido. */
export async function flagSimilar(prisma: PrismaClient, threatId: string): Promise<number> {
  const rows = await prisma.$queryRaw<{ id: string; sim: number }[]>`
    SELECT o.id, similarity(o.title, t.title)::float8 AS sim
    FROM threat t
    JOIN threat o ON o.id <> t.id AND o.merged_into_id IS NULL AND o.type = t.type
      AND o.first_seen_at > now() - interval '21 days' AND o.title % t.title
    WHERE t.id = ${threatId}::uuid
      -- Solo notas sin identificador oficial: los avisos con id propio (USN, FG-IR, VU#…) nunca son duplicados entre sí.
      AND NOT EXISTS (SELECT 1 FROM threat_identifier i WHERE i.threat_id = t.id AND i.scheme <> 'REF')
      AND NOT EXISTS (SELECT 1 FROM threat_identifier i WHERE i.threat_id = o.id AND i.scheme <> 'REF')
    ORDER BY sim DESC LIMIT 3`;
  let n = 0;
  for (const r of rows.filter((r) => r.sim >= SIMILARITY_THRESHOLD)) {
    await prisma.dedupCandidate.upsert({
      where: { threatA_threatB: { threatA: r.id, threatB: threatId } },
      create: { threatA: r.id, threatB: threatId, similarity: r.sim, reason: `títulos parecidos (${Math.round(r.sim * 100)} %)` },
      update: {},
    });
    n++;
  }
  return n;
}

/** Resuelve una propuesta de fusión (revisión manual). */
export async function resolveCandidate(prisma: PrismaClient, id: string, action: "merge" | "reject"): Promise<void> {
  const c = await prisma.dedupCandidate.findUniqueOrThrow({ where: { id } });
  if (c.status !== "pending") throw new Error(`La propuesta ${id} ya está ${c.status}`);
  if (action === "reject") {
    await prisma.dedupCandidate.update({ where: { id }, data: { status: "rejected", resolvedAt: new Date() } });
    return;
  }
  await prisma.$transaction(async (tx) => {
    const [a, b] = await Promise.all([tx.threat.findUniqueOrThrow({ where: { id: c.threatA } }), tx.threat.findUniqueOrThrow({ where: { id: c.threatB } })]);
    const [into, from] = a.createdAt <= b.createdAt ? [a, b] : [b, a];
    await mergeThreats(tx, into.mergedIntoId ?? into.id, from.id, `revisión manual: ${c.reason}`);
    await tx.dedupCandidate.update({ where: { id }, data: { status: "merged", resolvedAt: new Date() } });
  });
}

async function createThreat(tx: Tx, report: NormalizedReport, primary: { scheme: string; value: string }): Promise<string> {
  let slug = slugFor(primary);
  if (await tx.threat.findUnique({ where: { slug }, select: { id: true } })) slug = `${slug}-${keyOf(report.externalId).slice(0, 6)}`;
  const t = await tx.threat.create({
    data: { slug, type: report.threatType, title: report.title.slice(0, 500), firstSeenAt: new Date(), needsRescore: true },
    select: { id: true },
  });
  return t.id;
}

/** Reemplaza lo que esta fuente aporta a la amenaza: productos, referencias, remediaciones y CWEs. */
async function replaceDetails(tx: Tx, threatId: string, sourceId: string, r: NormalizedReport, opts: { additive: boolean }) {
  // Reportes por mención (varias notas de la misma fuente sobre una amenaza): se suma, no se reemplaza.
  if (!opts.additive) await tx.affectedProduct.deleteMany({ where: { threatId, sourceId } });
  if (r.affected?.length) {
    await tx.affectedProduct.createMany({
      data: r.affected.map((a) => {
        const ecosystem = normalizeEcosystem(a.ecosystem) ?? null;
        return {
          threatId,
          sourceId,
          vendor: a.vendor ?? null,
          product: a.product ?? null,
          cpe: a.cpe ?? null,
          ecosystem,
          packageName: a.packageName ?? null,
          purl: a.purl ?? null,
          language: primaryLanguage(ecosystem) ?? null,
          platforms: platformsFrom({ cpe: a.cpe, ecosystem: ecosystem ?? undefined, vendor: a.vendor, product: a.product }),
          ranges: (a.ranges ?? []) as unknown as Prisma.InputJsonValue,
          fixedVersions: a.fixedVersions ?? [],
          key: keyOf([a.vendor, a.product, ecosystem, a.packageName, a.cpe]),
        };
      }),
      skipDuplicates: true,
    });
  }

  if (!opts.additive) await tx.reference.deleteMany({ where: { threatId, sourceId } });
  if (r.references?.length) {
    await tx.reference.createMany({
      data: r.references.filter((x) => /^https?:\/\//i.test(x.url)).map((x) => ({ threatId, sourceId, url: x.url.slice(0, 2000), kind: x.kind })),
      skipDuplicates: true,
    });
  }

  if (!opts.additive) await tx.remediation.deleteMany({ where: { threatId, sourceId } });
  if (r.remediations?.length) {
    await tx.remediation.createMany({
      data: r.remediations.map((x) => ({
        threatId,
        sourceId,
        kind: x.kind,
        text: x.text.slice(0, 4000),
        fixedVersion: x.fixedVersion ?? null,
        sourceUrl: x.sourceUrl ?? null,
        origin: "source" as const,
        key: `${sourceId}:${keyOf([x.kind, x.text, x.fixedVersion])}`,
      })),
      skipDuplicates: true,
    });
  }

  const cwes = r.claims.cwes ?? [];
  if (cwes.length) {
    await tx.cwe.createMany({ data: cwes.map((id) => ({ id, name: cweName(id) ?? id, owaspCategory: owaspForCwe(id) ?? null })), skipDuplicates: true });
    await tx.threatCwe.createMany({ data: cwes.map((cweId) => ({ threatId, cweId })), skipDuplicates: true });
  }

  if (r.iocs?.length) await upsertIocs(tx, threatId, sourceId, r.iocs);

  if (r.tags?.length) {
    for (const t of r.tags.slice(0, 50)) {
      const value = t.value.slice(0, 200);
      await tx.tag.upsert({
        where: { threatId_kind_value: { threatId, kind: t.kind, value } },
        create: { threatId, kind: t.kind, value, aliases: (t.aliases ?? []).slice(0, 20) },
        update: { aliases: (t.aliases ?? []).slice(0, 20) },
      });
    }
  }
}

/** Inserta o actualiza IoCs (únicos por fuente, tipo y valor) y los cuelga de la amenaza. */
async function upsertIocs(tx: Tx, threatId: string, sourceId: string, iocs: NonNullable<NormalizedReport["iocs"]>) {
  const rows = new Map<string, (typeof iocs)[number]>();
  for (const i of iocs) rows.set(`${i.type}|${i.value}`, i);
  const list = [...rows.values()].slice(0, 5000);
  await tx.$executeRaw`
    INSERT INTO ioc (id, threat_id, source_id, type, value, first_seen, last_seen, confidence)
    SELECT gen_random_uuid(), ${threatId}::uuid, ${sourceId}, t::"IocType", v, fs, ls, c
    FROM unnest(${list.map((i) => i.type)}::text[], ${list.map((i) => i.value.slice(0, 2048))}::text[],
                ${list.map((i) => i.firstSeen ?? null)}::timestamptz[], ${list.map((i) => i.lastSeen ?? i.firstSeen ?? null)}::timestamptz[],
                ${list.map((i) => i.confidence ?? null)}::int[]) AS x(t, v, fs, ls, c)
    ON CONFLICT (source_id, type, value) DO UPDATE SET
      threat_id = EXCLUDED.threat_id,
      first_seen = LEAST(ioc.first_seen, EXCLUDED.first_seen),
      last_seen = GREATEST(ioc.last_seen, EXCLUDED.last_seen),
      confidence = COALESCE(EXCLUDED.confidence, ioc.confidence)`;
}

/**
 * Amenaza de otra fuente que comparte IoCs con el reporte: un hash basta; con IPs, dominios o URLs hacen falta dos.
 * Así un informe de investigación sin CVE se une a la familia de malware que ya tenía esos indicadores.
 */
async function threatSharingIocs(tx: Tx, sourceId: string, r: NormalizedReport): Promise<string | null> {
  if (!r.iocs?.length) return null;
  const list = r.iocs.slice(0, 2000);
  const rows = await tx.$queryRaw<{ threat_id: string; hits: bigint; hashes: bigint }[]>`
    SELECT i.threat_id, count(*) AS hits, count(*) FILTER (WHERE i.type IN ('md5', 'sha1', 'sha256')) AS hashes
    FROM ioc i
    JOIN unnest(${list.map((x) => x.type)}::text[], ${list.map((x) => x.value)}::text[]) AS q(t, v) ON i.type::text = q.t AND i.value = q.v
    JOIN threat th ON th.id = i.threat_id AND th.merged_into_id IS NULL
    WHERE i.source_id <> ${sourceId} AND i.threat_id IS NOT NULL
    GROUP BY i.threat_id ORDER BY hashes DESC, hits DESC LIMIT 1`;
  const best = rows[0];
  return best && (best.hashes > 0n || best.hits >= 2n) ? best.threat_id : null;
}

/** Fusiona `fromId` en `intoId`. Reversible: la amenaza absorbida queda con merged_into_id. */
export async function mergeThreats(tx: Tx, intoId: string, fromId: string, reason: string) {
  const move = async (table: string, uniqueCols: string[]) => {
    const conflict = uniqueCols.length
      ? `AND NOT EXISTS (SELECT 1 FROM "${table}" d WHERE d.threat_id = $1::uuid AND ${uniqueCols.map((c) => `d.${c} IS NOT DISTINCT FROM s.${c}`).join(" AND ")})`
      : "";
    await tx.$executeRawUnsafe(`UPDATE "${table}" s SET threat_id = $1::uuid WHERE s.threat_id = $2::uuid ${conflict}`, intoId, fromId);
    await tx.$executeRawUnsafe(`DELETE FROM "${table}" WHERE threat_id = $1::uuid`, fromId);
  };
  await move("threat_identifier", []);
  await move("source_report", []);
  await move("affected_product", ["source_id", "key"]);
  await move("remediation", ["key"]);
  await move("reference", ["url"]);
  await move("ioc", []);
  await move("timeline_event", ["kind", "source_id"]);
  await move("threat_cwe", ["cwe_id"]);
  await move("threat_technique", ["technique_id"]);
  await move("tag", ["kind", "value"]);
  await tx.threat.update({ where: { id: fromId }, data: { mergedIntoId: intoId, needsRescore: false } });
  await tx.threat.update({ where: { id: intoId }, data: { needsRescore: true } });
  await tx.dedupCandidate.upsert({
    where: { threatA_threatB: { threatA: intoId, threatB: fromId } },
    create: { threatA: intoId, threatB: fromId, similarity: 1, reason, status: "merged", resolvedAt: new Date() },
    update: { status: "merged", resolvedAt: new Date() },
  });
}

/** Inserta o actualiza puntajes EPSS y marca para recalcular las amenazas cuyo EPSS cambió. */
export async function upsertEpss(prisma: PrismaClient, rows: EpssInput[]): Promise<number> {
  if (rows.length === 0) return 0;
  const cves = rows.map((r) => r.cve);
  const scores = rows.map((r) => r.score);
  const pcts = rows.map((r) => r.percentile);
  const dates = rows.map((r) => r.date);
  const changed = await prisma.$executeRaw`
    INSERT INTO epss_score (cve, score, percentile, date)
    SELECT * FROM unnest(${cves}::text[], ${scores}::float8[], ${pcts}::float8[], ${dates}::date[])
    ON CONFLICT (cve) DO UPDATE
      SET previous = CASE WHEN epss_score.date < EXCLUDED.date THEN epss_score.score ELSE epss_score.previous END,
          score = EXCLUDED.score, percentile = EXCLUDED.percentile, date = EXCLUDED.date
      WHERE epss_score.score IS DISTINCT FROM EXCLUDED.score OR epss_score.percentile IS DISTINCT FROM EXCLUDED.percentile`;
  await prisma.$executeRaw`
    UPDATE threat t SET needs_rescore = true
    FROM threat_identifier i
    WHERE i.threat_id = t.id AND i.scheme = 'CVE' AND i.value = ANY(${cves}::text[])
      AND t.merged_into_id IS NULL
      AND (t.epss_score IS DISTINCT FROM (SELECT score FROM epss_score e WHERE e.cve = i.value))`;
  return changed;
}

export interface RescoreEvent {
  threatId: string;
  slug: string;
  title: string;
  kind: "new" | "kev" | "exploit" | "patch";
}

/**
 * Recalcula la vista consolidada de las amenazas marcadas (needs_rescore):
 * campos, confianza, prioridad, línea de tiempo y vector de búsqueda.
 */
export async function rescorePending(
  prisma: PrismaClient,
  metas: Map<string, SourceMeta>,
  opts: { limit?: number; ids?: string[] } = {},
): Promise<{ events: RescoreEvent[]; processed: number }> {
  const targets = await prisma.threat.findMany({
    where: { needsRescore: true, mergedIntoId: null, ...(opts.ids ? { id: { in: opts.ids } } : {}) },
    select: { id: true },
    take: opts.limit ?? 500,
  });
  const events: RescoreEvent[] = [];
  for (const { id } of targets) {
    const ev = await rescoreOne(prisma, metas, id);
    if (ev) events.push(ev);
  }
  return { events, processed: targets.length };
}

export async function rescoreOne(prisma: PrismaClient, metas: Map<string, SourceMeta>, id: string): Promise<RescoreEvent | null> {
  const t = await prisma.threat.findUnique({
    where: { id },
    include: {
      identifiers: true,
      reports: true,
      affected: { select: { fixedVersions: true } },
      references: { select: { kind: true } },
    },
  });
  if (!t) return null;
  if (t.reports.length === 0) {
    await prisma.threat.update({ where: { id }, data: { needsRescore: false } });
    return null;
  }

  const cve = t.identifiers.find((i) => i.scheme === "CVE")?.value;
  const epss = cve ? await prisma.epssScore.findUnique({ where: { cve } }) : null;

  const c = consolidate({
    identifiers: t.identifiers.map((i) => ({ scheme: i.scheme, value: i.value })),
    reports: t.reports.map((r) => {
      const meta = metas.get(r.sourceId);
      const claims = r.claims as Record<string, unknown>;
      return {
        sourceId: r.sourceId,
        sourceName: meta?.name ?? r.sourceId,
        tier: meta?.tier ?? "D",
        publisher: r.publisher,
        title: r.title,
        description: (claims.description as string | undefined) ?? null,
        excerpt: r.excerpt,
        publishedAt: r.publishedAt,
        modifiedAt: r.modifiedAt,
        fetchedAt: r.fetchedAt,
        threatType: (claims.threatType as NormalizedReport["threatType"]) ?? "vulnerability",
        claims: claims as NormalizedReport["claims"],
      };
    }),
    epss: epss ? { score: epss.score, percentile: epss.percentile, date: epss.date } : null,
    hasFixedVersion: t.affected.some((a) => a.fixedVersions.length > 0),
    hasPatchReference: t.references.some((r) => r.kind === "patch"),
    hasExploitReference: t.references.some((r) => r.kind === "exploit"),
  });

  const wasKev = t.isKev;
  const hadExploit = t.hasPublicExploit;
  const hadPatch = t.hasPatch;
  const firstScore = t.confidenceScore === 0 && t.priorityScore === 0 && t.sourceCount === 0;
  await prisma.$transaction(async (tx) => {
    await tx.threat.update({
      where: { id },
      data: {
        type: c.type,
        title: c.title.slice(0, 500),
        summaryTechnical: c.summaryTechnical,
        severity: c.severity,
        cvss31Score: c.cvss31?.score ?? null,
        cvss31Vector: c.cvss31?.vector ?? null,
        cvss40Score: c.cvss40?.score ?? null,
        cvss40Vector: c.cvss40?.vector ?? null,
        attackVector: c.attackVector,
        privilegesRequired: c.privilegesRequired,
        userInteraction: c.userInteraction,
        epssScore: c.epssScore,
        epssPercentile: c.epssPercentile,
        epssDate: c.epssDate,
        isKev: c.isKev,
        kevAddedAt: c.kevAddedAt,
        kevDueDate: c.kevDueDate,
        kevRansomware: c.kevRansomware,
        kevRequiredAction: c.kevRequiredAction,
        hasPublicExploit: c.hasPublicExploit,
        hasPatch: c.hasPatch,
        isRejected: c.isRejected,
        publishedAt: c.publishedAt,
        modifiedAt: c.modifiedAt,
        firstSeenAt: c.firstSeenAt < t.firstSeenAt ? c.firstSeenAt : t.firstSeenAt,
        sourceCount: c.sourceCount,
        confidenceScore: c.confidence.score,
        confidenceLabel: c.confidence.label,
        confidenceExplain: c.confidence.steps as unknown as Prisma.InputJsonValue,
        priorityScore: c.priority.score,
        priorityBand: c.priority.label,
        priorityExplain: c.priority.steps as unknown as Prisma.InputJsonValue,
        needsRescore: false,
      },
    });
    await tx.timelineEvent.deleteMany({ where: { threatId: id } });
    const seen = new Set<string>();
    const events = c.timeline.filter((e) => {
      const k = `${e.kind}:${e.sourceId}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    if (events.length) {
      await tx.timelineEvent.createMany({ data: events.map((e) => ({ threatId: id, kind: e.kind, at: e.at, sourceId: e.sourceId, note: e.note ?? null })) });
    }
    await tx.$executeRaw`SELECT threat_refresh_search(${id}::uuid)`;
  });

  if (firstScore) return { threatId: id, slug: t.slug, title: c.title, kind: "new" };
  if (!wasKev && c.isKev) return { threatId: id, slug: t.slug, title: c.title, kind: "kev" };
  if (!hadExploit && c.hasPublicExploit) return { threatId: id, slug: t.slug, title: c.title, kind: "exploit" };
  if (!hadPatch && c.hasPatch) return { threatId: id, slug: t.slug, title: c.title, kind: "patch" };
  return null;
}

/** Carga nombres de CWE y su categoría OWASP Top 10 2021 (datos de @threatpulse/core). Idempotente. */
export async function seedCwes(prisma: PrismaClient): Promise<number> {
  const rows = allMappedCwes();
  await prisma.$executeRaw`
    INSERT INTO cwe (id, name, owasp_category)
    SELECT * FROM unnest(${rows.map((r) => r.id)}::text[], ${rows.map((r) => r.name ?? r.id)}::text[], ${rows.map((r) => r.owasp)}::text[])
    ON CONFLICT (id) DO UPDATE SET
      name = CASE WHEN cwe.name = cwe.id THEN EXCLUDED.name ELSE cwe.name END,
      owasp_category = EXCLUDED.owasp_category`;
  return rows.length;
}
