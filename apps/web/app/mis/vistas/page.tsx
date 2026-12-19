import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { deleteView, regenerateFeedToken, saveView } from "@/app/mis/actions";
import { button, card, field, Flash, muted, subtle } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";
import { siteUrl } from "@/lib/site";

export default async function ViewsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser();
  const [t, sp] = await Promise.all([getTranslations("mine.views"), searchParams]);
  const views = await prisma.savedView.findMany({ where: { userId: user.id }, orderBy: { name: "asc" } });
  const site = siteUrl();
  return (
    <div className="space-y-4">
      <Flash sp={sp} />
      <p className={`text-sm ${muted}`}>{t("intro")}</p>
      <p className={`text-xs ${muted}`}>{t("feedsHint")}</p>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="views">
        {views.map((v) => (
          <li key={v.id} className="space-y-1.5 py-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Link href={v.query ? `/?${v.query}` : "/"} className="font-medium hover:underline">{v.name}</Link>
              <code className={`flex-1 truncate text-xs ${muted}`}>{v.query || "—"}</code>
              <form action={deleteView}><input type="hidden" name="id" value={v.id} /><button className={subtle}>{t("delete")}</button></form>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs" data-testid="view-feeds">
              <span className={muted}>{t("feeds")}</span>
              <span className="font-medium">RSS</span>
              <input readOnly aria-label={t("feedRss", { name: v.name })} value={`${site}/feeds/vista/${v.feedToken}/rss.xml`} className="min-w-48 flex-1 rounded border border-zinc-300 bg-white px-2 py-1 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900" />
              <span className="font-medium">Atom</span>
              <input readOnly aria-label={t("feedAtom", { name: v.name })} value={`${site}/feeds/vista/${v.feedToken}/atom.xml`} className="min-w-48 flex-1 rounded border border-zinc-300 bg-white px-2 py-1 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900" />
              <form action={regenerateFeedToken}><input type="hidden" name="id" value={v.id} /><button className={subtle}>{t("regenerate")}</button></form>
            </div>
          </li>
        ))}
        {!views.length && <li className={`py-2 text-sm ${muted}`}>{t("empty")}</li>}
      </ul>
      <form action={saveView} className={`${card} grid gap-3 md:grid-cols-[1fr_2fr_auto] md:items-end`}>
        <label className="text-sm">{t("name")}<input name="name" required maxLength={80} className={field} /></label>
        <label className="text-sm">{t("query")}<input name="query" maxLength={2000} placeholder="/?eco=npm&kev=yes" className={field} /></label>
        <button className={button}>{t("save")}</button>
      </form>
    </div>
  );
}
