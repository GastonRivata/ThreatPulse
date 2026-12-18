import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { saveWatchlist } from "@/app/mis/actions";
import { button, card, field, Flash, muted } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";

export default async function WatchlistsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser();
  const [t, sp] = await Promise.all([getTranslations("mine.watchlists"), searchParams]);
  const lists = await prisma.watchlist.findMany({ where: { userId: user.id }, orderBy: { name: "asc" }, include: { _count: { select: { items: true } } } });
  return (
    <div className="space-y-4">
      <Flash sp={sp} />
      <p className={`text-sm ${muted}`}>{t("intro")}</p>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="watchlists">
        {lists.map((l) => (
          <li key={l.id} className="flex flex-wrap items-baseline gap-3 py-2">
            <Link href={`/mis/watchlists/${l.id}`} className="font-medium hover:underline">{l.name}</Link>
            <span className={`text-xs ${muted}`}>{t("summary", { count: l._count.items, origin: l.origin })}</span>
          </li>
        ))}
        {!lists.length && <li className={`py-2 text-sm ${muted}`}>{t("empty")}</li>}
      </ul>

      <form action={saveWatchlist} className={`${card} space-y-3`}>
        <h2 className="text-base font-semibold">{t("new")}</h2>
        <label className="block text-sm">{t("name")}<input name="name" required maxLength={80} className={field} /></label>
        <label className="block text-sm">
          {t("file")}
          <input name="file" type="file" accept=".json,.txt,.xml,.mod,application/json,text/plain,text/xml" className={field} />
        </label>
        <p className={`text-xs ${muted}`}>{t("formats")}</p>
        <details className="text-sm">
          <summary className="cursor-pointer">{t("paste")}</summary>
          <div className="mt-2 grid gap-2">
            <select name="format" className={field} defaultValue="requirements.txt" aria-label={t("format")}>
              {["package.json", "package-lock.json", "requirements.txt", "pom.xml", "go.mod"].map((f) => <option key={f} value={f}>{f}</option>)}
            </select>
            <textarea name="text" rows={8} maxLength={2_000_000} className={`${field} font-mono text-xs`} aria-label={t("pasteLabel")} />
          </div>
        </details>
        <p className={`text-xs ${muted}`}>{t("privacy")}</p>
        <button className={button}>{t("save")}</button>
      </form>
    </div>
  );
}
