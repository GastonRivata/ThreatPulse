import Link from "next/link";
import { getLocale, getTranslations } from "next-intl/server";
import { createChannel, createRule, deleteChannel, deleteRule, testChannel, toggleRule } from "@/app/mis/actions";
import { Tag } from "@/components/badges";
import { button, card, field, Flash, muted, subtle } from "@/components/mine-ui";
import { prisma } from "@/lib/db";
import { fmtDateTime } from "@/lib/format";
import { requireUser } from "@/lib/session";

export default async function AlertsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser();
  const [t, sp, locale] = await Promise.all([getTranslations("mine.alerts"), searchParams, getLocale()]);
  const [channels, rules, watchlists, deliveries] = await Promise.all([
    prisma.alertChannel.findMany({ where: { userId: user.id }, orderBy: { createdAt: "asc" } }),
    prisma.alertRule.findMany({ where: { userId: user.id }, orderBy: { createdAt: "asc" }, include: { watchlist: { select: { name: true } }, channels: { include: { channel: { select: { name: true } } } } } }),
    prisma.watchlist.findMany({ where: { userId: user.id }, orderBy: { name: "asc" }, select: { id: true, name: true } }),
    prisma.alertDelivery.findMany({
      where: { rule: { userId: user.id } }, orderBy: { createdAt: "desc" }, take: 30,
      include: { threat: { select: { slug: true, title: true } }, channel: { select: { name: true } }, rule: { select: { name: true } } },
    }),
  ]);

  return (
    <div className="space-y-5">
      <Flash sp={sp} />

      <section className={`${card} space-y-3`} aria-labelledby="channels">
        <h2 id="channels" className="text-base font-semibold">{t("channels")}</h2>
        <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="channels">
          {channels.map((c) => (
            <li key={c.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
              <Tag>{t(`kinds.${c.kind}`)}</Tag>
              <span className="font-medium">{c.name}</span>
              <span className={`text-xs ${muted}`}>{c.label}</span>
              {c.lastError ? <span className="text-xs text-red-700 dark:text-red-400">{t("lastError", { error: c.lastError })}</span> : c.lastOkAt ? <span className={`text-xs ${muted}`}>{t("lastOk", { date: fmtDateTime(c.lastOkAt, locale) })}</span> : null}
              <span className="ml-auto flex gap-1">
                <form action={testChannel}><input type="hidden" name="id" value={c.id} /><button className={subtle}>{t("test")}</button></form>
                <form action={deleteChannel}><input type="hidden" name="id" value={c.id} /><button className={subtle}>{t("delete")}</button></form>
              </span>
            </li>
          ))}
          {!channels.length && <li className={`py-2 text-sm ${muted}`}>{t("noChannels")}</li>}
        </ul>
        <details open={!channels.length}>
          <summary className="cursor-pointer text-sm font-medium">{t("newChannel")}</summary>
          <div className="mt-3 grid gap-4 md:grid-cols-2">
            {(["email", "telegram", "slack", "discord", "webhook"] as const).map((kind) => (
              <form key={kind} action={createChannel} className="space-y-2 rounded border border-zinc-200 p-3 dark:border-zinc-800" aria-label={t(`kinds.${kind}`)}>
                <input type="hidden" name="kind" value={kind} />
                <p className="text-sm font-medium">{t(`kinds.${kind}`)}</p>
                <label className="block text-xs">{t("channelName")}<input name="name" required maxLength={80} className={field} /></label>
                {kind === "email" && <label className="block text-xs">{t("fields.to")}<input name="to" type="email" required className={field} /></label>}
                {kind === "telegram" && (
                  <>
                    <label className="block text-xs">{t("fields.botToken")}<input name="botToken" required autoComplete="off" className={field} /></label>
                    <label className="block text-xs">{t("fields.chatId")}<input name="chatId" required className={field} /></label>
                  </>
                )}
                {(kind === "slack" || kind === "discord" || kind === "webhook") && (
                  <label className="block text-xs">{t(`fields.url_${kind}`)}<input name="url" type="url" required autoComplete="off" placeholder="https://" className={field} /></label>
                )}
                {kind === "webhook" && <label className="block text-xs">{t("fields.secret")}<input name="secret" autoComplete="off" className={field} /></label>}
                <button className={button}>{t("add")}</button>
              </form>
            ))}
          </div>
          <p className={`mt-2 text-xs ${muted}`}>{t("secretsNote")}</p>
        </details>
      </section>

      <section className={`${card} space-y-3`} aria-labelledby="rules">
        <h2 id="rules" className="text-base font-semibold">{t("rules")}</h2>
        <ul className="divide-y divide-zinc-100 dark:divide-zinc-900" data-testid="rules">
          {rules.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
              <span className="font-medium">{r.name}</span>
              {!r.enabled && <Tag>{t("paused")}</Tag>}
              <span className={`text-xs ${muted}`}>
                {[r.watchlist && t("ruleWatchlist", { name: r.watchlist.name }), r.filters && t("ruleFilters"), r.follows && t("ruleFollows")].filter(Boolean).join(" · ") || t("ruleAll")}
                {" → "}{r.channels.map((c) => c.channel.name).join(", ")}
              </span>
              {r.filters && <Link href={`/?${r.filters}`} className="text-xs underline">{t("seeFilters")}</Link>}
              <span className="ml-auto flex gap-1">
                <form action={toggleRule}><input type="hidden" name="id" value={r.id} /><button className={subtle}>{r.enabled ? t("pause") : t("resume")}</button></form>
                <form action={deleteRule}><input type="hidden" name="id" value={r.id} /><button className={subtle}>{t("delete")}</button></form>
              </span>
            </li>
          ))}
          {!rules.length && <li className={`py-2 text-sm ${muted}`}>{t("noRules")}</li>}
        </ul>
        {channels.length > 0 ? (
          <details open={!rules.length}>
            <summary className="cursor-pointer text-sm font-medium">{t("newRule")}</summary>
            <form action={createRule} className="mt-3 grid gap-3 md:grid-cols-2">
              <label className="block text-sm">{t("ruleName")}<input name="name" required maxLength={80} className={field} /></label>
              <label className="block text-sm">
                {t("watchlist")}
                <select name="watchlistId" className={field} defaultValue={watchlists[0]?.id ?? ""}>
                  <option value="">{t("noWatchlist")}</option>
                  {watchlists.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                </select>
              </label>
              <label className="block text-sm md:col-span-2">
                {t("filters")}
                <input name="filters" maxLength={2000} placeholder="/?sev=critical,high&kev=yes" className={field} />
                <span className={`mt-1 block text-xs ${muted}`}>{t("filtersHint")}</span>
              </label>
              <fieldset className="text-sm">
                <legend>{t("sendTo")}</legend>
                {channels.map((c, i) => (
                  <label key={c.id} className="mr-3 inline-flex items-center gap-1.5"><input type="checkbox" name="channels" value={c.id} defaultChecked={i === 0} />{c.name}</label>
                ))}
              </fieldset>
              <label className="inline-flex items-center gap-1.5 text-sm"><input type="checkbox" name="follows" />{t("alsoFollows")}</label>
              <div className="md:col-span-2"><button className={button}>{t("createRule")}</button></div>
            </form>
          </details>
        ) : (
          <p className={`text-sm ${muted}`}>{t("needChannel")}</p>
        )}
      </section>

      <section className={card} aria-labelledby="history">
        <h2 id="history" className="mb-2 text-base font-semibold">{t("history")}</h2>
        <ul className="divide-y divide-zinc-100 text-sm dark:divide-zinc-900" data-testid="deliveries">
          {deliveries.map((d) => (
            <li key={d.id} className="flex flex-wrap items-center gap-2 py-1.5">
              <Tag tone={d.status === "sent" ? "emerald" : d.status === "failed" ? "red" : "zinc"}>{t(`status.${d.status}`)}</Tag>
              <Link href={`/amenaza/${d.threat.slug}`} className="hover:underline">{d.threat.title}</Link>
              <span className={`text-xs ${muted}`}>{d.rule.name} → {d.channel.name} · {fmtDateTime(d.sentAt ?? d.createdAt, locale)}{d.error ? ` · ${d.error}` : ""}</span>
            </li>
          ))}
          {!deliveries.length && <li className={`py-2 ${muted}`}>{t("noHistory")}</li>}
        </ul>
      </section>
    </div>
  );
}
