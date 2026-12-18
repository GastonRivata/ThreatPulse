import type { Metadata } from "next";
import { getLocale, getTranslations } from "next-intl/server";
import { prisma } from "@/lib/db";
import { RefreshOnSourceRun } from "@/components/live";
import { fmtDateTime, fmtNumber, safeHref, timeAgo } from "@/lib/format";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("sources"))("title") };
}

export default async function SourcesPage() {
  const [t, locale] = await Promise.all([getTranslations(), getLocale()]);
  const [sources, counts, runs, epssCount, recent] = await Promise.all([
    prisma.source.findMany({ orderBy: [{ tier: "asc" }, { name: "asc" }] }),
    prisma.sourceReport.groupBy({ by: ["sourceId"], _count: { _all: true } }),
    prisma.$queryRaw<{ source_id: string; status: string; started_at: Date; finished_at: Date | null; created: number; updated: number; rejected: number; error: string | null }[]>`
      SELECT DISTINCT ON (source_id) source_id, status, started_at, finished_at, created, updated, rejected, error
      FROM ingest_run ORDER BY source_id, started_at DESC`,
    prisma.epssScore.count(),
    // Últimas 10 corridas de cada fuente, para ver si falla seguido o fue algo puntual.
    prisma.$queryRaw<{ source_id: string; status: string; started_at: Date }[]>`
      SELECT source_id, status, started_at FROM (
        SELECT source_id, status, started_at, row_number() OVER (PARTITION BY source_id ORDER BY started_at DESC) AS n FROM ingest_run
      ) r WHERE n <= 10 ORDER BY source_id, started_at`,
  ]);
  const history = new Map<string, typeof recent>();
  for (const r of recent) history.set(r.source_id, [...(history.get(r.source_id) ?? []), r]);
  const count = new Map(counts.map((c) => [c.sourceId, c._count._all]));
  const lastRun = new Map(runs.map((r) => [r.source_id, r]));
  const now = new Date();
  const failing = sources.filter((s) => s.enabled && s.consecutiveFailures > 0).length;
  const skipped = sources.filter((s) => !s.enabled || lastRun.get(s.id)?.status === "skipped").length;
  const ok = sources.filter((s) => s.enabled && s.consecutiveFailures === 0 && ["success", "partial"].includes(lastRun.get(s.id)?.status ?? "")).length;
  const waiting = sources.length - ok - failing - skipped;
  const DOT: Record<string, string> = {
    success: "bg-emerald-600", partial: "bg-amber-500", failed: "bg-red-600", skipped: "bg-zinc-300 dark:bg-zinc-700", running: "bg-sky-500",
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">{t("sources.title")}</h1>
        <RefreshOnSourceRun />
      </div>
      <p className="text-sm font-medium" data-testid="sources-summary">{t("sources.summary", { ok, failing, skipped, waiting })}</p>
      <p className="text-sm text-zinc-700 dark:text-zinc-300">{t("sources.intro")}</p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{t("sources.caption")}</caption>
          <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-600 dark:border-zinc-800 dark:text-zinc-400">
            <tr>
              {(["source", "tier", "every", "lastRun", "lastSuccess", "items", "lastError"] as const).map((c) => (
                <th key={c} scope="col" className="py-2 pr-3">{t(`sources.cols.${c}`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sources.map((s) => {
              const r = lastRun.get(s.id);
              const items = s.id === "epss" ? epssCount : (count.get(s.id) ?? 0);
              const failing = s.consecutiveFailures > 0;
              const home = safeHref(s.homepage);
              return (
                <tr key={s.id} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                  <td className="py-2 pr-3">
                    {home ? <a href={home} rel="noopener noreferrer nofollow" target="_blank" className="underline-offset-2 hover:underline">{s.name}</a> : s.name}
                    {!s.enabled && <span className="ml-2 text-xs text-zinc-600">{t("sources.disabled")}</span>}
                  </td>
                  <td className="py-2 pr-3">{s.tier} · {t(`tier.${s.tier}`)}</td>
                  <td className="py-2 pr-3">{t("sources.every", { every: s.every })}</td>
                  <td className="py-2 pr-3">
                    {r ? (
                      <span className={r.status === "failed" ? "text-red-700 dark:text-red-400" : r.status === "running" ? "text-sky-700 dark:text-sky-400" : ""}>
                        {t.has(`runStatus.${r.status}`) ? t(`runStatus.${r.status}`) : r.status} · {timeAgo(r.started_at, now, locale)}
                        <span className="mt-1 flex gap-0.5" role="img" aria-label={`${t("sources.recentRuns")}: ${(history.get(s.id) ?? []).map((h) => (t.has(`runStatus.${h.status}`) ? t(`runStatus.${h.status}`) : h.status)).join(", ")}`}>
                          {(history.get(s.id) ?? []).map((h, i) => (
                            <span key={i} title={t("sources.runDot", { status: t.has(`runStatus.${h.status}`) ? t(`runStatus.${h.status}`) : h.status, when: fmtDateTime(h.started_at, locale) })} className={`h-2.5 w-2.5 rounded-sm ${DOT[h.status] ?? DOT.skipped}`} />
                          ))}
                        </span>
                        <span className="block text-xs text-zinc-600 dark:text-zinc-400">
                          {t("sources.runCounts", { created: r.created, updated: r.updated })}
                          {r.rejected ? t("sources.rejectedCount", { count: r.rejected }) : ""}
                        </span>
                      </span>
                    ) : (
                      t("sources.pending")
                    )}
                  </td>
                  <td className="py-2 pr-3" title={fmtDateTime(s.lastSuccessAt, locale)}>{timeAgo(s.lastSuccessAt, now, locale)}</td>
                  <td className="py-2 pr-3 tabular-nums">{fmtNumber(items, locale)}</td>
                  <td className={`py-2 text-xs ${failing ? "text-red-700 dark:text-red-400" : "text-zinc-600 dark:text-zinc-400"}`}>
                    {s.lastError ? `${s.lastError} ${t("sources.failuresInRow", { count: s.consecutiveFailures })}` : "—"}
                    {s.pausedUntil && s.pausedUntil > now && <span className="block">{t("sources.pausedUntil", { date: fmtDateTime(s.pausedUntil, locale) })}</span>}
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
