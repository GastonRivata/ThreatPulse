import Link from "next/link";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { getLocale, getTranslations } from "next-intl/server";
import {
  countActiveFilters, ECOSYSTEMS, LANGUAGES, owaspCategoryName, parseFilters, serializeFilters, SORTS, withFilter,
  type FilterKey, type Filters,
} from "@threatpulse/core";
import { ConfidenceBadge, PriorityBadge, SeverityBadge, Tag } from "@/components/badges";
import { isEarlySignal } from "@/lib/explain";
import { FilterPanel } from "@/components/filter-panel";
import { NewThreatsBanner } from "@/components/live";
import { saveView } from "@/app/mis/actions";
import { currentUser } from "@/lib/session";
import { prisma } from "@/lib/db";
import { fmtDate, fmtNumber, fmtPercent } from "@/lib/format";
import { listThreats } from "@/lib/threats";

export const dynamic = "force-dynamic";

type SP = Promise<Record<string, string | string[] | undefined>>;

const href = (f: Filters) => {
  const qs = serializeFilters(f);
  return qs ? `/?${qs}` : "/";
};

export default async function ThreatsPage({ searchParams }: { searchParams: SP }) {
  const { filters: f, invalid } = parseFilters(await searchParams);

  // URL canónica: sin campos vacíos del formulario y en orden estable, para compartirla.
  const current = new URL(((await headers()).get("x-url") ?? "/"), "http://x").search.replace(/^\?/, "");
  const canonical = serializeFilters(f);
  // Para el feed y la API: los mismos filtros, sin el número de página.
  const noPage = serializeFilters({ ...f, page: undefined });
  if (!invalid.length && current !== canonical) redirect(href(f));

  const [t, locale, user] = await Promise.all([getTranslations(), getLocale(), currentUser()]);
  const since24h = new Date(Date.now() - 86_400_000);
  const [result, total, kevCount, last24, sources] = await Promise.all([
    listThreats(f),
    prisma.threat.count({ where: { mergedIntoId: null, isRejected: false } }),
    prisma.threat.count({ where: { mergedIntoId: null, isKev: true } }),
    prisma.threat.count({ where: { mergedIntoId: null, firstSeenAt: { gte: since24h } } }),
    prisma.source.findMany({ select: { id: true, name: true }, orderBy: { name: "asc" } }),
  ]);
  const sourceName = new Map(sources.map((s) => [s.id, s.name]));
  const active = countActiveFilters(f);

  const valueLabel = (key: FilterKey, v: string): string => {
    switch (key) {
      case "lang": return LANGUAGES[v as keyof typeof LANGUAGES] ?? v;
      case "eco": return ECOSYSTEMS[v as keyof typeof ECOSYSTEMS]?.label ?? v;
      case "sev": return t(`severity.${v}`);
      case "type": return t(`type.${v}`);
      case "platform": return t(`filters.platforms.${v}`);
      case "av": return t(`filters.av.${v}`);
      case "tier": return `${v} · ${t(`tier.${v}`)}`;
      case "source": return sourceName.get(v) ?? v;
      case "owasp": return owaspCategoryName(v, locale);
      case "kev": case "exploit": case "patch": case "rejected": return t(`filters.${v === "yes" ? "yes" : "no"}`);
      case "auth": case "ui": return t(`filters.${key}${v === "none" ? "None" : "Required"}`);
      default: return v;
    }
  };
  const chips = (Object.keys(f) as FilterKey[]).filter((k) => k !== "sort" && k !== "page" && f[k] !== undefined);

  return (
    <div className="space-y-6">
      <h1 className="sr-only">{t("list.title")}</h1>
      <section className="grid grid-cols-3 gap-2 sm:gap-3" aria-label={t("list.title")}>
        <Stat label={t("list.statTotal")} value={fmtNumber(total, locale)} />
        <Stat label={t("list.statKev")} value={fmtNumber(kevCount, locale)} />
        <Stat label={t("list.stat24h")} value={fmtNumber(last24, locale)} />
      </section>

      <form method="get" action="/" className="grid gap-6 lg:grid-cols-[18rem_1fr]">
        <aside className="order-2 lg:order-1">
          <FilterPanel f={f} sources={sources} />
          <button className="mt-3 w-full rounded bg-zinc-900 px-3 py-1.5 text-sm text-white dark:bg-zinc-100 dark:text-zinc-900">{t("list.apply")}</button>
        </aside>

        <div className="order-1 min-w-0 space-y-4 lg:order-2">
          <div className="flex flex-wrap items-end gap-3" role="search">
            <div className="min-w-64 flex-1">
              <label htmlFor="q" className="mb-1 block text-xs font-medium">{t("list.search")}</label>
              <input id="q" name="q" type="search" defaultValue={f.q ?? ""} placeholder={t("list.searchPlaceholder")}
                className="w-full rounded border border-zinc-300 bg-transparent px-3 py-1.5 text-sm dark:border-zinc-700" />
            </div>
            <div>
              <label htmlFor="sort" className="mb-1 block text-xs font-medium">{t("list.sort")}</label>
              <select id="sort" name="sort" defaultValue={f.sort ?? ""} className="rounded border border-zinc-300 bg-transparent px-2 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-950">
                <option value="">{t("list.sorts.priority")}</option>
                {SORTS.filter((s) => s !== "priority").map((s) => <option key={s} value={s}>{t(`list.sorts.${s}`)}</option>)}
              </select>
            </div>
            <button className="rounded bg-zinc-900 px-3 py-1.5 text-sm text-white dark:bg-zinc-100 dark:text-zinc-900">{t("list.apply")}</button>
          </div>

          {invalid.length > 0 && (
            <p role="status" className="rounded border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
              {t("list.invalidParams", { params: invalid.join(", ") })}
            </p>
          )}

          {chips.length > 0 && (
            <div className="flex flex-wrap items-center gap-2" aria-label={t("list.activeFilters")}>
              {chips.map((k) => {
                const v = f[k];
                const text = Array.isArray(v) ? v.map((x) => valueLabel(k, String(x))).join(", ") : valueLabel(k, String(v));
                const name = t(`filters.names.${k}`);
                return (
                  <Link key={k} href={href(withFilter(f, k, undefined))} aria-label={t("list.removeFilter", { name })}
                    className="inline-flex items-center gap-1 rounded-full border border-zinc-300 px-2 py-0.5 text-xs hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-900">
                    <span className="text-zinc-600 dark:text-zinc-400">{name}:</span> {text} <span aria-hidden>×</span>
                  </Link>
                );
              })}
              {active > 1 && <Link href={f.sort ? `/?sort=${f.sort}` : "/"} className="text-xs underline">{t("list.clearAll")}</Link>}
            </div>
          )}

          <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
            <p aria-live="polite" data-testid="result-count"><strong>{t("list.results", { count: result.total })}</strong></p>
            <NewThreatsBanner />
            {active > 0 && <p className="text-xs text-zinc-600 dark:text-zinc-400">{t("list.copyLink")}</p>}
            <p className="flex gap-2 text-xs">
              <a href={`/feeds/rss.xml${noPage ? `?${noPage}` : ""}`} type="application/rss+xml" className="underline" data-testid="feed-link">{t("list.feed")}</a>
              <a href={`/api/v1/amenazas${noPage ? `?${noPage}` : ""}`} type="application/json" className="underline">{t("list.api")}</a>
            </p>
            {user && active > 0 && (
              // Va dentro del formulario de filtros, que no puede contener otro <form>: los campos apuntan
              // con el atributo form al formulario "save-view", que está fuera.
              <div className="flex items-center gap-1 text-xs">
                <input form="save-view" type="hidden" name="query" value={canonical} />
                <input form="save-view" name="name" required maxLength={80} placeholder={t("mine.views.namePlaceholder")} aria-label={t("mine.views.name")} className="w-40 rounded border border-zinc-300 bg-white px-2 py-1 dark:border-zinc-700 dark:bg-zinc-900" />
                <button form="save-view" className="rounded border border-zinc-300 px-2 py-1 hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-900">{t("mine.views.save")}</button>
              </div>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="threat-table">
              <caption className="sr-only">{t("list.caption")}</caption>
              <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-600 dark:border-zinc-800 dark:text-zinc-400">
                <tr>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.id")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.title")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.severity")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.priority")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.confidence")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.epss")}</th>
                  <th scope="col" className="py-2 pr-3">{t("list.cols.sources")}</th>
                  <th scope="col" className="py-2">{t("list.cols.published")}</th>
                </tr>
              </thead>
              <tbody>
                {result.items.map((x) => {
                  const main = x.identifiers.find((i) => i.scheme === "CVE") ?? x.identifiers[0];
                  const vm = result.versionMatches?.get(x.id);
                  const pkgs = [...new Set(x.affected.map((a) => a.packageName ?? a.product).filter(Boolean))].slice(0, 2);
                  return (
                    <tr key={x.id} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                      <td className="whitespace-nowrap py-2 pr-3 font-mono text-xs">{main?.value}</td>
                      <td className="py-2 pr-3">
                        <Link href={`/amenaza/${x.slug}`} className="font-medium hover:underline">{x.title}</Link>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {x.type !== "vulnerability" && <Tag>{t(`type.${x.type}`)}</Tag>}
                          {x.isKev && <Tag tone="red">KEV</Tag>}
                          {x.kevRansomware && <Tag tone="purple">ransomware</Tag>}
                          {!x.isKev && x.hasPublicExploit && <Tag tone="red">exploit</Tag>}
                          {isEarlySignal(x.confidenceExplain) && <Tag tone="purple" title={t("threat.earlySignalHint")}>{t("threat.earlySignal")}</Tag>}
                          {pkgs.map((p) => <Tag key={p} title={p ?? undefined}>{p}</Tag>)}
                          {vm && (
                            <Tag tone="red">
                              {t("list.versionAffected")}{vm.fixedIn ? ` · ${t("list.fixedIn", { version: vm.fixedIn })}` : ""}{vm.approximate ? ` · ${t("list.approximate")}` : ""}
                            </Tag>
                          )}
                        </div>
                      </td>
                      <td className="py-2 pr-3"><SeverityBadge severity={x.severity} score={x.cvss31Score ?? x.cvss40Score} /></td>
                      <td className="py-2 pr-3"><PriorityBadge band={x.priorityBand} score={x.priorityScore} /></td>
                      <td className="py-2 pr-3"><ConfidenceBadge label={x.confidenceLabel} score={x.confidenceScore} /></td>
                      <td className="whitespace-nowrap py-2 pr-3 tabular-nums">{fmtPercent(x.epssScore, locale)}</td>
                      <td className="py-2 pr-3 text-xs text-zinc-700 dark:text-zinc-300">{[...new Set(x.reports.map((r) => sourceName.get(r.sourceId) ?? r.sourceId))].join(", ")}</td>
                      <td className="whitespace-nowrap py-2 text-xs">{fmtDate(x.publishedAt, locale)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {result.items.length === 0 && (
              <p className="py-8 text-center text-sm text-zinc-600 dark:text-zinc-400">
                {total === 0 ? <Link className="underline" href="/fuentes">{t("list.emptyNoData")}</Link> : t("list.empty")}
              </p>
            )}
          </div>

          {result.pages > 1 && (
            <nav className="flex items-center justify-between text-sm" aria-label={t("list.pageOf", { page: result.page, pages: result.pages })}>
              {result.page > 1 ? <Link rel="prev" className="underline" href={href({ ...f, page: result.page - 1 === 1 ? undefined : result.page - 1 })}>← {t("list.prev")}</Link> : <span />}
              <span>{t("list.pageOf", { page: result.page, pages: result.pages })}</span>
              {result.page < result.pages ? <Link rel="next" className="underline" href={href({ ...f, page: result.page + 1 })}>{t("list.next")} →</Link> : <span />}
            </nav>
          )}
        </div>
      </form>
      {user && active > 0 && <form id="save-view" action={saveView} className="hidden" />}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-zinc-200 p-2 sm:p-4 dark:border-zinc-800">
      <div className="text-xs text-zinc-600 dark:text-zinc-400">{label}</div>
      <div className="text-lg font-semibold tabular-nums sm:text-2xl">{value}</div>
    </div>
  );
}
