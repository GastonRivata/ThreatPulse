import type { Metadata } from "next";
import Link from "next/link";
import { getLocale, getTranslations } from "next-intl/server";
import { ECOSYSTEMS, serializeFilters, type Filters } from "@threatpulse/core";
import { BarList } from "@/components/bar-list";
import { SeverityBadge, Tag } from "@/components/badges";
import { LiveFeed } from "@/components/live";
import { getDashboard, parseRange, RANGES, type Range } from "@/lib/dashboard";
import { fmtNumber, fmtPercent } from "@/lib/format";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("dashboard"))("title") };
}

const list = (f: Partial<Filters>) => {
  const qs = serializeFilters(f as Filters);
  return qs ? `/?${qs}` : "/";
};
const day = (d: Date) => d.toISOString().slice(0, 10);
const card = "rounded-lg border border-zinc-200 p-4 dark:border-zinc-800";

export default async function DashboardPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const range = parseRange((await searchParams).rango);
  const [t, locale, data] = await Promise.all([getTranslations(), getLocale(), getDashboard(range)]);
  const fmt = (n: number) => fmtNumber(n, locale);
  const count = (n: number) => t("dashboard.threatCount", { count: n });
  const now = new Date();
  const since = { pubFrom: day(data.since) };

  const tiles: { label: string; value: number; href: string; testid: string }[] = [
    { label: t("dashboard.new24h"), value: data.newIn24h, href: list({ pubFrom: day(new Date(now.getTime() - 86_400_000)) }), testid: "kpi-24h" },
    { label: t("dashboard.new7d"), value: data.newIn7d, href: list({ pubFrom: day(new Date(now.getTime() - 7 * 86_400_000)) }), testid: "kpi-7d" },
    { label: t("dashboard.kevRecent"), value: data.kevRecent, href: list({ kev: "yes", sort: "updated" }), testid: "kpi-kev" },
    { label: t("dashboard.p1", { range: t(`dashboard.ranges.${range}`) }), value: data.p1InRange, href: list({ ...since, prio: ["P1"] }), testid: "kpi-p1" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{t("dashboard.title")}</h1>
          <p className="text-sm text-zinc-700 dark:text-zinc-300">{t("dashboard.intro")}</p>
        </div>
        <nav aria-label={t("dashboard.range")} className="flex gap-1 text-sm">
          {(Object.keys(RANGES) as Range[]).map((r) => (
            <Link
              key={r}
              href={r === "7d" ? "/panel" : `/panel?rango=${r}`}
              aria-current={r === range ? "page" : undefined}
              className={`rounded px-2.5 py-1 ${r === range ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900" : "border border-zinc-300 hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-900"}`}
            >
              {t(`dashboard.ranges.${r}`)}
            </Link>
          ))}
        </nav>
      </div>

      <section aria-label={t("dashboard.kpis")} className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {tiles.map((k) => (
          <Link key={k.testid} href={k.href} data-testid={k.testid} className={`${card} block hover:bg-zinc-50 dark:hover:bg-zinc-900`}>
            <span className="block text-sm text-zinc-600 dark:text-zinc-400">{k.label}</span>
            <span className="mt-1 block text-3xl font-semibold tabular-nums">{fmt(k.value)}</span>
          </Link>
        ))}
      </section>

      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <div className="space-y-6">
          <section className={`${card} grid gap-6 md:grid-cols-2`} aria-labelledby="charts">
            <h2 id="charts" className="sr-only">{t("dashboard.charts")}</h2>
            <BarList
              caption={t("dashboard.byType", { range: t(`dashboard.ranges.${range}`) })}
              items={data.byType.map((b) => ({ key: b.key, label: t(`type.${b.key}`), count: b.count, href: list({ ...since, type: [b.key] as Filters["type"] }) }))}
              countLabel={count}
              format={fmt}
            />
            <BarList
              caption={t("dashboard.bySeverity", { range: t(`dashboard.ranges.${range}`) })}
              items={data.bySeverity.map((b) => ({ key: b.key, label: t(`severity.${b.key}`), count: b.count, href: b.key === "unknown" ? undefined : list({ ...since, sev: [b.key] as Filters["sev"] }) }))}
              countLabel={count}
              format={fmt}
            />
            <div className="md:col-span-2">
              <BarList
                caption={t("dashboard.byEcosystem", { range: t(`dashboard.ranges.${range}`) })}
                items={data.byEcosystem.map((b) => ({
                  key: b.key,
                  label: b.key === "_other" ? t("dashboard.otherEcosystems") : (ECOSYSTEMS[b.key as keyof typeof ECOSYSTEMS]?.label ?? b.key),
                  count: b.count,
                  href: b.key === "_other" ? undefined : list({ ...since, eco: [b.key] }),
                }))}
                countLabel={count}
                format={fmt}
              />
              <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400">{t("dashboard.ecosystemNote")}</p>
            </div>
          </section>

          <section className={card} aria-labelledby="top-epss">
            <h2 id="top-epss" className="mb-1 text-base font-semibold">{t("dashboard.topEpss", { range: t(`dashboard.ranges.${range}`) })}</h2>
            <p className="mb-3 text-xs text-zinc-600 dark:text-zinc-400">{t("dashboard.topEpssHint")}</p>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" data-testid="top-epss">
                <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-600 dark:border-zinc-800 dark:text-zinc-400">
                  <tr>
                    <th scope="col" className="py-1.5 pr-3">{t("dashboard.cols.threat")}</th>
                    <th scope="col" className="py-1.5 pr-3">{t("dashboard.cols.severity")}</th>
                    <th scope="col" className="py-1.5 pr-3 text-right">EPSS</th>
                    <th scope="col" className="py-1.5 text-right">{t("dashboard.cols.percentile")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.topEpss.map((x) => (
                    <tr key={x.slug} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                      <td className="py-1.5 pr-3">
                        <Link href={`/amenaza/${x.slug}`} className="hover:underline">{x.title}</Link>
                        {x.isKev && <> <Tag tone="red">KEV</Tag></>}
                      </td>
                      <td className="py-1.5 pr-3"><SeverityBadge severity={x.severity} /></td>
                      <td className="whitespace-nowrap py-1.5 pr-3 text-right tabular-nums">{fmtPercent(x.epssScore, locale)}</td>
                      <td className="whitespace-nowrap py-1.5 text-right tabular-nums">{fmtPercent(x.epssPercentile, locale)}</td>
                    </tr>
                  ))}
                  {data.topEpss.length === 0 && (
                    <tr><td colSpan={4} className="py-2 text-zinc-600 dark:text-zinc-400">{t("dashboard.none")}</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <section className={card} aria-labelledby="live">
          <h2 id="live" className="mb-2 text-base font-semibold">{t("dashboard.live")}</h2>
          <LiveFeed initial={data.latest} />
        </section>
      </div>
    </div>
  );
}
