import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { deleteView, saveView } from "@/app/mis/actions";
import { button, card, field, Flash, muted, subtle } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";

export default async function ViewsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser();
  const [t, sp] = await Promise.all([getTranslations("mine.views"), searchParams]);
  const views = await prisma.savedView.findMany({ where: { userId: user.id }, orderBy: { name: "asc" } });
  return (
    <div className="space-y-4">
      <Flash sp={sp} />
      <p className={`text-sm ${muted}`}>{t("intro")}</p>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="views">
        {views.map((v) => (
          <li key={v.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <Link href={v.query ? `/?${v.query}` : "/"} className="font-medium hover:underline">{v.name}</Link>
            <code className={`flex-1 truncate text-xs ${muted}`}>{v.query || "—"}</code>
            <form action={deleteView}><input type="hidden" name="id" value={v.id} /><button className={subtle}>{t("delete")}</button></form>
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
