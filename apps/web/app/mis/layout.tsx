import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { requireUser } from "@/lib/session";

export const dynamic = "force-dynamic";

export default async function MineLayout({ children }: { children: React.ReactNode }) {
  const user = await requireUser();
  const t = await getTranslations("mine");
  const links = [
    ["/mis", "overview"],
    ["/mis/vistas", "views"],
    ["/mis/siguiendo", "following"],
    ["/mis/watchlists", "watchlists"],
    ["/mis/alertas", "alerts"],
  ] as const;
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="text-xl font-semibold">{t("title")}</h1>
        <span className="text-xs text-zinc-600 dark:text-zinc-400">{user.email}</span>
      </div>
      <nav aria-label={t("title")} className="flex flex-wrap gap-1 border-b border-zinc-200 pb-2 text-sm dark:border-zinc-800">
        {links.map(([href, key]) => (
          <Link key={href} href={href} className="rounded px-2.5 py-1 hover:bg-zinc-100 dark:hover:bg-zinc-900">{t(`nav.${key}`)}</Link>
        ))}
      </nav>
      {children}
    </div>
  );
}
