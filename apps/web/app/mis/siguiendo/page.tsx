import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { toggleFollow } from "@/app/mis/actions";
import { PriorityBadge, SeverityBadge, Tag } from "@/components/badges";
import { muted, subtle } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/session";

export default async function FollowingPage() {
  const user = await requireUser();
  const t = await getTranslations("mine.following");
  const follows = await prisma.follow.findMany({
    where: { userId: user.id },
    orderBy: { createdAt: "desc" },
    include: { threat: { select: { id: true, slug: true, title: true, severity: true, priorityBand: true, priorityScore: true, isKev: true, hasPublicExploit: true, hasPatch: true } } },
  });
  return (
    <div className="space-y-3">
      <p className={`text-sm ${muted}`}>{t("intro")}</p>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="following">
        {follows.map(({ threat: x }) => (
          <li key={x.id} className="flex flex-wrap items-center gap-2 py-2">
            <SeverityBadge severity={x.severity} />
            <PriorityBadge band={x.priorityBand} score={x.priorityScore} />
            {x.isKev && <Tag tone="red">KEV</Tag>}
            {x.hasPublicExploit && <Tag tone="red">exploit</Tag>}
            {x.hasPatch && <Tag tone="emerald">{t("patch")}</Tag>}
            <Link href={`/amenaza/${x.slug}`} className="flex-1 font-medium hover:underline">{x.title}</Link>
            <form action={toggleFollow}>
              <input type="hidden" name="threatId" value={x.id} />
              <input type="hidden" name="back" value="/mis/siguiendo" />
              <button className={subtle}>{t("unfollow")}</button>
            </form>
          </li>
        ))}
        {!follows.length && <li className={`py-2 text-sm ${muted}`}>{t("empty")}</li>}
      </ul>
    </div>
  );
}
