import Link from "next/link";
import { Prisma } from "@threatpulse/db";
import { ConfidenceBadge, PriorityBadge, SeverityBadge } from "@/components/badges";
import { prisma } from "@/lib/db";
import { explainConfidence } from "@/lib/explain";
import { fmtDate } from "@/lib/format";
import { toPrefixTsQuery } from "@/lib/search";

export const dynamic = "force-dynamic";

type SP = Promise<Record<string, string | string[] | undefined>>;

export default async function Home({ searchParams }: { searchParams: SP }) {
  const sp = await searchParams;
  const q = typeof sp.q === "string" ? sp.q.slice(0, 200) : "";
  const kev = sp.kev === "1";
  const tsq = toPrefixTsQuery(q);

  const where: Prisma.ThreatWhereInput = { mergedIntoId: null, isRejected: false, ...(kev ? { isKev: true } : {}) };
  if (tsq) {
    const ids = await prisma.$queryRaw<{ id: string }[]>`
      SELECT id FROM threat WHERE search_vector @@ to_tsquery('simple', ${tsq}) AND merged_into_id IS NULL LIMIT 500`;
    where.id = { in: ids.map((r) => r.id) };
  }

  const since24h = new Date(Date.now() - 86_400_000);
  const [threats, total, kevCount, last24, sources] = await Promise.all([
    prisma.threat.findMany({
      where,
      orderBy: [{ priorityScore: "desc" }, { publishedAt: "desc" }],
      take: 100,
      include: { identifiers: { select: { scheme: true, value: true } }, reports: { select: { sourceId: true } } },
    }),
    prisma.threat.count({ where: { mergedIntoId: null, isRejected: false } }),
    prisma.threat.count({ where: { mergedIntoId: null, isKev: true } }),
    prisma.threat.count({ where: { mergedIntoId: null, firstSeenAt: { gte: since24h } } }),
    prisma.source.findMany({ select: { id: true, name: true } }),
  ]);
  const sourceName = new Map(sources.map((s) => [s.id, s.name]));

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-3" aria-label="Resumen">
        <Stat label="Amenazas" value={total} />
        <Stat label="Explotadas (CISA KEV)" value={kevCount} />
        <Stat label="Nuevas en 24 h" value={last24} />
      </section>

      <form className="flex flex-wrap items-center gap-3" role="search">
        <label className="sr-only" htmlFor="q">Buscar</label>
        <input
          id="q"
          name="q"
          defaultValue={q}
          placeholder="CVE, producto, paquete…"
          className="w-80 rounded border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700"
        />
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" name="kev" value="1" defaultChecked={kev} /> Solo explotadas (KEV)
        </label>
        <button className="rounded bg-zinc-900 px-3 py-1.5 text-sm text-white dark:bg-zinc-100 dark:text-zinc-900">Filtrar</button>
      </form>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Amenazas ordenadas por prioridad</caption>
          <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
            <tr>
              <th className="py-2 pr-3">ID</th>
              <th className="py-2 pr-3">Título</th>
              <th className="py-2 pr-3">Severidad</th>
              <th className="py-2 pr-3">Prioridad</th>
              <th className="py-2 pr-3">Confianza</th>
              <th className="py-2 pr-3">EPSS</th>
              <th className="py-2 pr-3">Fuentes</th>
              <th className="py-2">Publicada</th>
            </tr>
          </thead>
          <tbody>
            {threats.map((t) => {
              const main = t.identifiers.find((i) => i.scheme === "CVE") ?? t.identifiers[0];
              return (
                <tr key={t.id} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                  <td className="whitespace-nowrap py-2 pr-3 font-mono text-xs">{main?.value}</td>
                  <td className="py-2 pr-3">
                    {t.title}
                    {t.isKev && <span className="ml-2 rounded bg-red-100 px-1 text-xs text-red-800 dark:bg-red-950 dark:text-red-300">KEV</span>}
                    {t.kevRansomware && <span className="ml-1 rounded bg-purple-100 px-1 text-xs text-purple-800 dark:bg-purple-950 dark:text-purple-300">ransomware</span>}
                  </td>
                  <td className="py-2 pr-3"><SeverityBadge severity={t.severity} score={t.cvss31Score ?? t.cvss40Score} /></td>
                  <td className="py-2 pr-3"><PriorityBadge band={t.priorityBand} score={t.priorityScore} /></td>
                  <td className="py-2 pr-3"><ConfidenceBadge label={t.confidenceLabel} score={t.confidenceScore} explain={explainConfidence(t.confidenceExplain)} /></td>
                  <td className="py-2 pr-3 tabular-nums">{t.epssScore != null ? `${(t.epssScore * 100).toFixed(1)} %` : "—"}</td>
                  <td className="py-2 pr-3 text-xs text-zinc-600 dark:text-zinc-400">{[...new Set(t.reports.map((r) => sourceName.get(r.sourceId) ?? r.sourceId))].join(", ")}</td>
                  <td className="whitespace-nowrap py-2 text-xs">{fmtDate(t.publishedAt)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {threats.length === 0 && (
          <p className="py-8 text-center text-sm text-zinc-500">
            Todavía no hay datos. El worker está cargando las fuentes; mirá el <Link className="underline" href="/fuentes">estado de fuentes</Link>.
          </p>
        )}
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded border border-zinc-200 p-4 dark:border-zinc-800">
      <div className="text-xs text-zinc-500">{label}</div>
      <div className="text-2xl font-semibold tabular-nums">{value.toLocaleString("es-AR")}</div>
    </div>
  );
}
