import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { card, muted } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("mine"))("title"), robots: { index: false } };
}

export default async function MinePage() {
  const user = await requireUser();
  const t = await getTranslations("mine");
  const [views, follows, watchlists, rules, pending, sent24] = await Promise.all([
    prisma.savedView.count({ where: { userId: user.id } }),
    prisma.follow.count({ where: { userId: user.id } }),
    prisma.watchlist.count({ where: { userId: user.id } }),
    prisma.alertRule.count({ where: { userId: user.id, enabled: true } }),
    prisma.alertDelivery.count({ where: { rule: { userId: user.id }, status: "pending" } }),
    prisma.alertDelivery.count({ where: { rule: { userId: user.id }, status: "sent", sentAt: { gte: new Date(Date.now() - 86_400_000) } } }),
  ]);
  const tiles = [
    ["/mis/vistas", t("nav.views"), views],
    ["/mis/siguiendo", t("nav.following"), follows],
    ["/mis/watchlists", t("nav.watchlists"), watchlists],
    ["/mis/alertas", t("overview.activeRules"), rules],
  ] as const;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {tiles.map(([href, label, n]) => (
          <Link key={href} href={href} className={`${card} block hover:bg-zinc-50 dark:hover:bg-zinc-900`}>
            <span className={`block text-sm ${muted}`}>{label}</span>
            <span className="mt-1 block text-3xl font-semibold tabular-nums">{n}</span>
          </Link>
        ))}
      </div>
      <p className="text-sm">{t("overview.deliveries", { sent: sent24, pending })}</p>
      {watchlists === 0 && <p className={`text-sm ${muted}`}>{t("overview.start")}</p>}
    </div>
  );
}
