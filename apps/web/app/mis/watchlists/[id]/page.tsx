import Link from "next/link";
import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { watchlistMatches } from "@threatpulse/db";
import { deleteWatchlist } from "@/app/mis/actions";
import { PriorityBadge, SeverityBadge, Tag } from "@/components/badges";
import { card, Flash, muted, subtle } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";

export default async function WatchlistPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser();
  const [{ id }, sp, t] = await Promise.all([params, searchParams, getTranslations("mine.watchlists")]);
  if (!/^[0-9a-f-]{36}$/.test(id)) notFound();
  const list = await prisma.watchlist.findFirst({ where: { id, userId: user.id }, include: { items: { orderBy: { packageName: "asc" } } } });
  if (!list) notFound();

  const matches = await watchlistMatches(prisma, list.items);
  const threats = await prisma.threat.findMany({
    where: { id: { in: [...new Set(matches.map((m) => m.threatId))] } },
    select: { id: true, slug: true, title: true, severity: true, priorityBand: true, priorityScore: true, isKev: true },
  });
  const byId = new Map(threats.map((x) => [x.id, x]));
  const rows = matches
    .map((m) => ({ m, x: byId.get(m.threatId)! }))
    .filter((r) => r.x)
    .sort((a, b) => Number(b.m.status === "affected") - Number(a.m.status === "affected") || b.x.priorityScore - a.x.priorityScore);
  const affected = rows.filter((r) => r.m.status === "affected").length;

  return (
    <div className="space-y-4">
      <Flash sp={sp} />
      {sp.ok === "saved" && typeof sp.n === "string" && <p className="text-sm">{t("loaded", { n: Number(sp.n) || 0, skipped: Number(sp.skipped) || 0 })}</p>}
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-lg font-semibold">{list.name}</h2>
        <form action={deleteWatchlist}><input type="hidden" name="id" value={list.id} /><button className={subtle}>{t("delete")}</button></form>
      </div>
      <p className="text-sm" data-testid="watchlist-summary">{t("matchSummary", { affected, review: rows.length - affected, packages: list.items.length })}</p>

      <section className={card} aria-labelledby="matches">
        <h3 id="matches" className="mb-2 font-semibold">{t("matches")}</h3>
        <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="watchlist-matches">
          {rows.slice(0, 200).map(({ m, x }) => (
            <li key={`${x.id}|${m.packageName}`} className="flex flex-wrap items-center gap-2 py-2 text-sm">
              <Tag tone={m.status === "affected" ? "red" : "zinc"}>{m.status === "affected" ? t("affected") : t("review")}</Tag>
              <SeverityBadge severity={x.severity} />
              <PriorityBadge band={x.priorityBand} score={x.priorityScore} />
              {x.isKev && <Tag tone="red">KEV</Tag>}
              <Link href={`/amenaza/${x.slug}`} className="font-medium hover:underline">{x.title}</Link>
              <span className={`text-xs ${muted}`}>
                {m.packageName} {m.version ?? t("noVersion")}{m.fixedIn ? ` → ${t("fixedIn", { version: m.fixedIn })}` : ""}
              </span>
            </li>
          ))}
          {!rows.length && <li className={`py-2 text-sm ${muted}`}>{t("noMatches")}</li>}
        </ul>
      </section>

      <details className={card}>
        <summary className="cursor-pointer font-semibold">{t("packages", { count: list.items.length })}</summary>
        <table className="mt-2 w-full text-left text-sm">
          <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1">{t("package")}</th><th>{t("ecosystem")}</th><th>{t("version")}</th></tr></thead>
          <tbody>
            {list.items.map((i) => (
              <tr key={i.id} className="border-t border-zinc-100 dark:border-zinc-900"><td className="py-1 font-mono text-xs">{i.packageName}</td><td>{i.ecosystem}</td><td className="font-mono text-xs">{i.version ?? i.spec ?? "—"}</td></tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
