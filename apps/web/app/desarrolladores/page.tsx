import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { API_DEFAULT_LIMIT, API_MAX_LIMIT, API_RATE_LIMIT } from "@/lib/api-config";
import { FILTER_PARAMS } from "@/lib/openapi";
import { siteUrl } from "@/lib/site";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("dev");
  return { title: t("title") };
}

const card = "rounded-lg border border-zinc-200 p-4 dark:border-zinc-800";
const h2 = "mb-2 text-lg font-semibold";
const pre = "overflow-x-auto rounded bg-zinc-100 p-3 font-mono text-xs leading-relaxed dark:bg-zinc-900";
const muted = "text-zinc-600 dark:text-zinc-400";

export default async function DevelopersPage() {
  const t = await getTranslations("dev");
  const site = siteUrl();
  const api = `${site}/api/v1`;
  return (
    <article className="max-w-4xl space-y-6">
      <header className="space-y-2">
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="text-sm">{t("intro", { limit: API_RATE_LIMIT })}</p>
        <p className="text-sm">
          {t("spec")} <a className="underline" href="/api/v1/openapi.json">/api/v1/openapi.json</a>
        </p>
      </header>

      <section className={card} aria-labelledby="endpoints">
        <h2 id="endpoints" className={h2}>{t("endpoints")}</h2>
        <table className="w-full text-left text-sm" data-testid="endpoints">
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-900">
            <tr><td className="py-1.5 pr-3 font-mono text-xs">GET /api/v1/amenazas</td><td>{t("epList", { def: API_DEFAULT_LIMIT, max: API_MAX_LIMIT })}</td></tr>
            <tr><td className="py-1.5 pr-3 font-mono text-xs">GET /api/v1/amenazas/{"{id}"}</td><td>{t("epDetail")}</td></tr>
            <tr><td className="py-1.5 pr-3 font-mono text-xs">GET /api/v1/fuentes</td><td>{t("epSources")}</td></tr>
            <tr><td className="py-1.5 pr-3 font-mono text-xs">GET /feeds/rss.xml · /feeds/atom.xml</td><td>{t("epFeeds")}</td></tr>
          </tbody>
        </table>
      </section>

      <section className={card} aria-labelledby="examples">
        <h2 id="examples" className={h2}>{t("examples")}</h2>
        <p className="mb-1 text-sm">{t("exList")}</p>
        <pre className={pre}>{`curl "${api}/amenazas?eco=PyPI&kev=yes&cvssMin=7&limit=20"`}</pre>
        <p className="mb-1 mt-3 text-sm">{t("exPage")}</p>
        <pre className={pre}>{`curl "${api}/amenazas?eco=PyPI&kev=yes&cvssMin=7&limit=20&cursor=<next_cursor>"`}</pre>
        <p className="mb-1 mt-3 text-sm">{t("exSync")}</p>
        <pre className={pre}>{`curl "${api}/amenazas?sort=updated&updated_since=2026-12-01T00:00:00Z&limit=100"`}</pre>
        <p className="mb-1 mt-3 text-sm">{t("exDetail")}</p>
        <pre className={pre}>{`curl "${api}/amenazas/cve-2021-44228"`}</pre>
        <p className={`mt-3 text-xs ${muted}`}>{t("iocNote")}</p>
      </section>

      <section className={card} aria-labelledby="limits">
        <h2 id="limits" className={h2}>{t("limits")}</h2>
        <p className="text-sm">{t("limitsText", { limit: API_RATE_LIMIT })}</p>
      </section>

      <section className={card} aria-labelledby="filters">
        <h2 id="filters" className={h2}>{t("filters")}</h2>
        <p className="mb-2 text-sm">{t("filtersText")}</p>
        <table className="w-full text-left text-sm" data-testid="filters">
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-900">
            {FILTER_PARAMS.map((p) => (
              <tr key={p.name}>
                <td className="py-1 pr-3 align-top font-mono text-xs">{p.name}</td>
                <td className="py-1">
                  {p.description}
                  {typeof p.schema.description === "string" && <span className={`block text-xs ${muted}`}>{p.schema.description}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className={card} aria-labelledby="feeds">
        <h2 id="feeds" className={h2}>{t("feeds")}</h2>
        <p className="text-sm">{t("feedsText")}</p>
        <pre className={`${pre} mt-2`}>{`${site}/feeds/rss.xml?kev=yes&sev=critical\n${site}/feeds/atom.xml?eco=npm`}</pre>
        <p className="mt-2 text-sm">{t("feedsViews")}</p>
      </section>

      <section className={card} aria-labelledby="ai">
        <h2 id="ai" className={h2}>{t("ai")}</h2>
        <p className="text-sm">{t("aiText")}</p>
      </section>

      <section className={card} aria-labelledby="terms">
        <h2 id="terms" className={h2}>{t("terms")}</h2>
        <p className="text-sm">{t("termsText")}</p>
      </section>
    </article>
  );
}
