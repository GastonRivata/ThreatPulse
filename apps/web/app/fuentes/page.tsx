import type { Metadata } from "next";
import { prisma } from "@/lib/db";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { es } from "@/messages/es";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Estado de fuentes" };

export default async function SourcesPage() {
  const [sources, counts, runs] = await Promise.all([
    prisma.source.findMany({ orderBy: [{ tier: "asc" }, { name: "asc" }] }),
    prisma.sourceReport.groupBy({ by: ["sourceId"], _count: { _all: true } }),
    prisma.$queryRaw<{ source_id: string; status: string; started_at: Date; finished_at: Date | null; created: number; updated: number; rejected: number; error: string | null }[]>`
      SELECT DISTINCT ON (source_id) source_id, status, started_at, finished_at, created, updated, rejected, error
      FROM ingest_run ORDER BY source_id, started_at DESC`,
  ]);
  const epssCount = await prisma.epssScore.count();
  const count = new Map(counts.map((c) => [c.sourceId, c._count._all]));
  const lastRun = new Map(runs.map((r) => [r.source_id, r]));

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Estado de fuentes</h1>
      <p className="text-sm text-zinc-600 dark:text-zinc-400">
        Cada fuente corre en su propia cola. Si una falla cinco veces seguidas se pausa una hora y el resto sigue funcionando.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
            <tr>
              <th className="py-2 pr-3">Fuente</th>
              <th className="py-2 pr-3">Nivel</th>
              <th className="py-2 pr-3">Frecuencia</th>
              <th className="py-2 pr-3">Última corrida</th>
              <th className="py-2 pr-3">Último éxito</th>
              <th className="py-2 pr-3">Ítems</th>
              <th className="py-2">Último error</th>
            </tr>
          </thead>
          <tbody>
            {sources.map((s) => {
              const r = lastRun.get(s.id);
              const items = s.id === "epss" ? epssCount : (count.get(s.id) ?? 0);
              const failing = s.consecutiveFailures > 0;
              return (
                <tr key={s.id} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                  <td className="py-2 pr-3">
                    <a href={s.homepage} rel="noopener noreferrer" target="_blank" className="underline-offset-2 hover:underline">{s.name}</a>
                    {!s.enabled && <span className="ml-2 text-xs text-zinc-500">(desactivada)</span>}
                  </td>
                  <td className="py-2 pr-3">{s.tier} · {es.tier[s.tier]}</td>
                  <td className="py-2 pr-3">cada {s.every}</td>
                  <td className="py-2 pr-3">
                    {r ? (
                      <span className={r.status === "failed" ? "text-red-600" : r.status === "running" ? "text-sky-600" : ""}>
                        {es.runStatus[r.status as keyof typeof es.runStatus] ?? r.status} · {timeAgo(r.started_at)}
                        <span className="block text-xs text-zinc-500">+{r.created} nuevas, {r.updated} actualizadas{r.rejected ? `, ${r.rejected} rechazadas` : ""}</span>
                      </span>
                    ) : (
                      "pendiente"
                    )}
                  </td>
                  <td className="py-2 pr-3" title={fmtDateTime(s.lastSuccessAt)}>{timeAgo(s.lastSuccessAt)}</td>
                  <td className="py-2 pr-3 tabular-nums">{items.toLocaleString("es-AR")}</td>
                  <td className={`py-2 text-xs ${failing ? "text-red-600" : "text-zinc-500"}`}>
                    {s.lastError ? `${s.lastError} (${s.consecutiveFailures} seguidas)` : "—"}
                    {s.pausedUntil && s.pausedUntil > new Date() && <span className="block">Pausada hasta {fmtDateTime(s.pausedUntil)}</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
