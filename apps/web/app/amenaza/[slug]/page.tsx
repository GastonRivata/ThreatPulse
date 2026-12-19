import type { Metadata } from "next";
import Link from "next/link";
import { notFound, permanentRedirect } from "next/navigation";
import { getLocale, getTranslations } from "next-intl/server";
import { checkVersion, cweName, defang, markdownToPlain, owaspCategoryName, owaspForCwe, type VersionRange } from "@threatpulse/core";
import { toggleFollow } from "@/app/mis/actions";
import { currentUser } from "@/lib/session";
import { prisma } from "@/lib/db";
import { ConfidenceBadge, PriorityBadge, SeverityBadge, Tag } from "@/components/badges";
import { ScoreExplain } from "@/components/score-explain";
import { isEarlySignal, priorityBreakdown, readSteps } from "@/lib/explain";
import { productLabel } from "@/lib/export";
import { fmtDate, fmtDateTime, fmtPercent, hostOf, safeHref } from "@/lib/format";
import { rangesText, readRanges, shortVersion } from "@/lib/ranges";
import { getThreat, type ThreatDetail } from "@/lib/threat-detail";
import { aiVisible } from "@/lib/site";

export const dynamic = "force-dynamic";

type Params = Promise<{ slug: string }>;
type SP = Promise<Record<string, string | string[] | undefined>>;

const str = (v: string | string[] | undefined, max = 100) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const mainId = (t: ThreatDetail) => (t.identifiers.find((i) => i.scheme === "CVE") ?? t.identifiers[0])?.value ?? t.slug;

export async function generateMetadata({ params }: { params: Params }): Promise<Metadata> {
  const { threat } = await getThreat((await params).slug.slice(0, 200));
  return threat ? { title: `${mainId(threat)}: ${threat.title}`.slice(0, 120) } : {};
}

const card = "rounded border border-zinc-200 p-4 dark:border-zinc-800";
const h2 = "mb-3 text-lg font-semibold";
const muted = "text-zinc-600 dark:text-zinc-400";
const KIND_ORDER = ["upgrade", "mitigation", "workaround", "config", "verify", "detection"];

/** Paquetes o productos sobre los que se puede verificar una versión. */
function versionTargets(t: ThreatDetail) {
  const map = new Map<string, { label: string; entries: { ecosystem: string | null; ranges: VersionRange[]; fixedVersions: string[] }[] }>();
  for (const a of t.affected) {
    const ranges = readRanges(a.ranges);
    if (!ranges.length && !a.fixedVersions.length) continue;
    const label = productLabel(a);
    if (!label) continue;
    const key = `${a.ecosystem ?? "-"}|${label}`;
    const cur = map.get(key) ?? { label: a.ecosystem ? `${label} (${a.ecosystem})` : label, entries: [] };
    cur.entries.push({ ecosystem: a.ecosystem, ranges, fixedVersions: a.fixedVersions });
    map.set(key, cur);
  }
  return map;
}

export default async function ThreatPage({ params, searchParams }: { params: Params; searchParams: SP }) {
  const slug = (await params).slug.slice(0, 200);
  const sp = await searchParams;
  const { threat: t, redirectTo } = await getThreat(slug);
  if (redirectTo) permanentRedirect(`/amenaza/${redirectTo}`);
  if (!t) notFound();

  const [tr, locale, user] = await Promise.all([getTranslations(), getLocale(), currentUser()]);
  const following = user ? Boolean(await prisma.follow.findUnique({ where: { userId_threatId: { userId: user.id, threatId: t.id } } })) : false;
  const sourceName = new Map(t.reports.map((r) => [r.sourceId, r.source.name]));
  const cvss = t.cvss31Score != null ? { v: "3.1", score: t.cvss31Score, vector: t.cvss31Vector } : t.cvss40Score != null ? { v: "4.0", score: t.cvss40Score, vector: t.cvss40Vector } : null;

  // Qué hacer ahora: remediaciones de las fuentes + actualizaciones derivadas de versiones corregidas.
  const showAi = aiVisible();
  const aiSteps = showAi ? t.remediations.filter((r) => r.origin === "ai") : [];
  const remediations = t.remediations.filter((r) => r.origin !== "ai").sort((a, b) => KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind));
  const hasUpgrade = remediations.some((r) => r.kind === "upgrade");
  const derived = hasUpgrade
    ? []
    : [...new Map(t.affected.filter((a) => a.packageName && a.fixedVersions.length).map((a) => [`${a.ecosystem}|${a.packageName}`, a])).values()].slice(0, 10);

  // Verificador de versión.
  const targets = versionTargets(t);
  const vPkg = str(sp.pkg, 300);
  const vVersion = str(sp.v);
  const target = vPkg ? targets.get(vPkg) : undefined;
  const check = target && vVersion ? checkVersion(vVersion, target.entries) : undefined;

  const affected = t.affected.slice(0, 100);
  const exportBase = `/amenaza/${t.slug}/exportar?formato=`;
  const description = t.summaryTechnical ? markdownToPlain(t.summaryTechnical) : null;

  return (
    <article className="space-y-6">
      <p className="text-sm"><Link href="/" className="underline">← {tr("threat.backToList")}</Link></p>

      <header className="space-y-3">
        <p className="flex flex-wrap gap-2 font-mono text-sm" aria-label={tr("threat.identifiers")}>
          {t.identifiers.map((i) => <span key={`${i.scheme}:${i.value}`} className="rounded bg-zinc-100 px-1.5 py-0.5 dark:bg-zinc-800">{i.value}</span>)}
        </p>
        <h1 className="text-2xl font-semibold leading-tight">{t.title}</h1>
        <div className="flex flex-wrap items-center gap-2">
          <Tag>{tr(`type.${t.type}`)}</Tag>
          <SeverityBadge severity={t.severity} score={cvss?.score} />
          <PriorityBadge band={t.priorityBand} score={t.priorityScore} />
          <ConfidenceBadge label={t.confidenceLabel} score={t.confidenceScore} />
          {t.isKev && <Tag tone="red">CISA KEV</Tag>}
          {t.kevRansomware && <Tag tone="purple">ransomware</Tag>}
          {t.isRejected && <Tag>{tr("threat.rejected")}</Tag>}
          {isEarlySignal(t.confidenceExplain) && <Tag tone="purple" title={tr("threat.earlySignalHint")}>{tr("threat.earlySignal")}</Tag>}
          {t.tags.filter((g) => g.kind === "family" || g.kind === "actor").slice(0, 6).map((g) => (
            <Tag key={`${g.kind}:${g.value}`} title={tr(`threat.tagKind.${g.kind}`)}>{tr(`threat.tagKind.${g.kind}`)}: {g.value}</Tag>
          ))}
        </div>
        <p className={`text-xs ${muted}`}>
          {tr("threat.published", { date: fmtDate(t.publishedAt, locale) })} · {tr("threat.updated", { date: fmtDate(t.modifiedAt, locale) })} · {tr("threat.firstSeen", { date: fmtDateTime(t.firstSeenAt, locale) })}
        </p>
        <nav aria-label={tr("threat.export")} className="flex flex-wrap items-center gap-2 text-sm">
          <span className={muted}>{tr("threat.export")}:</span>
          {(["json", "md", "csv", "stix"] as const).map((f) => (
            <a key={f} href={`${exportBase}${f}`} className="rounded border border-zinc-300 px-2 py-0.5 hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-900" download>
              {f === "md" ? "Markdown" : f === "stix" ? "STIX 2.1" : f.toUpperCase()}
            </a>
          ))}
          {user && (
            <form action={toggleFollow} className="ml-2">
              <input type="hidden" name="threatId" value={t.id} />
              <input type="hidden" name="back" value={`/amenaza/${t.slug}`} />
              <button data-testid="follow" aria-pressed={following} className="rounded border border-zinc-300 px-2 py-0.5 hover:bg-zinc-100 aria-pressed:bg-zinc-900 aria-pressed:text-white dark:border-zinc-700 dark:hover:bg-zinc-900 dark:aria-pressed:bg-zinc-100 dark:aria-pressed:text-zinc-900">
                {following ? tr("mine.following.unfollow") : tr("mine.following.follow")}
              </button>
            </form>
          )}
        </nav>
      </header>

      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <div className="min-w-0 space-y-6">
          {showAi && t.aiSummary && (
            <section className={`${card} border-l-4 border-l-violet-500`} aria-labelledby="ai-summary" data-testid="ai-summary">
              <h2 id="ai-summary" className={h2}>{tr("threat.aiSummary")}</h2>
              <p className="text-sm leading-relaxed">{t.aiSummary}</p>
              <p className={`mt-2 text-xs ${muted}`} data-testid="ai-label">
                {tr("threat.aiLabel", { model: t.aiModel ?? "Claude", date: fmtDateTime(t.aiGeneratedAt, locale) })}
              </p>
            </section>
          )}

          <section className={`${card} border-l-4 border-l-blue-600`} aria-labelledby="what-to-do" data-testid="what-to-do">
            <h2 id="what-to-do" className={h2}>{tr("threat.whatToDo")}</h2>
            {remediations.length === 0 && derived.length === 0 && !t.kevRequiredAction && aiSteps.length === 0 ? (
              <p className="text-sm">{tr("threat.whatToDoEmpty")}</p>
            ) : (
              <ol className="list-decimal space-y-2 pl-5 text-sm">
                {t.kevRequiredAction && !remediations.some((r) => r.text === t.kevRequiredAction) && (
                  <li><strong>{tr("threat.kevAction")}:</strong> {t.kevRequiredAction}</li>
                )}
                {remediations.map((r, i) => (
                  <li key={i}>
                    <strong>{tr(`threat.remediationKind.${r.kind}`)}:</strong> {r.text}
                    {r.sourceId && <span className={`block text-xs ${muted}`}>{tr("threat.fromSource", { source: sourceName.get(r.sourceId) ?? r.sourceId })}</span>}
                  </li>
                ))}
                {derived.map((a) => (
                  <li key={`${a.ecosystem}|${a.packageName}`}>
                    <strong>{tr("threat.remediationKind.upgrade")}:</strong> {tr("threat.upgradeTo", { pkg: a.packageName!, version: a.fixedVersions.map(shortVersion).join(" / ") })}
                    <span className={`block text-xs ${muted}`}>{tr("threat.fromSource", { source: sourceName.get(a.sourceId) ?? a.sourceId })}</span>
                  </li>
                ))}
              </ol>
            )}
            {aiSteps.length > 0 && (
              <div className="mt-4 border-t border-zinc-200 pt-3 dark:border-zinc-800" data-testid="ai-steps">
                <h3 className="text-sm font-medium">{tr("threat.aiSteps")}</h3>
                <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-sm">
                  {aiSteps.map((r, i) => (
                    <li key={i}><strong>{tr(`threat.remediationKind.${r.kind}`)}:</strong> {r.text}</li>
                  ))}
                </ol>
                <p className={`mt-2 text-xs ${muted}`}>{tr("threat.aiStepsLabel")}</p>
              </div>
            )}
          </section>

          <section className={card} aria-labelledby="desc">
            <h2 id="desc" className={h2}>{tr("threat.technical")}</h2>
            {description ? <p className="whitespace-pre-line text-sm leading-relaxed">{description}</p> : <p className={`text-sm ${muted}`}>{tr("threat.noDescription")}</p>}
          </section>

          <section className={card} aria-labelledby="affects">
            <h2 id="affects" className={h2}>{tr("threat.affects")}</h2>
            {affected.length === 0 ? (
              <p className={`text-sm ${muted}`}>{tr("threat.affectsEmpty")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className={`border-b border-zinc-200 text-xs uppercase dark:border-zinc-800 ${muted}`}>
                    <tr>
                      {(["product", "ecosystem", "ranges", "fixed", "source"] as const).map((c) => <th key={c} scope="col" className="py-1 pr-3">{tr(`threat.affectedCols.${c}`)}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {affected.map((a, i) => (
                      <tr key={i} className="border-b border-zinc-100 align-top dark:border-zinc-900">
                        <td className="py-1 pr-3 font-mono text-xs">{productLabel(a)}</td>
                        <td className="py-1 pr-3">{a.ecosystem ?? "—"}</td>
                        <td className="py-1 pr-3 font-mono text-xs">{rangesText(a.ranges)}</td>
                        <td className="py-1 pr-3 font-mono text-xs">{a.fixedVersions.map(shortVersion).join(", ") || "—"}</td>
                        <td className={`py-1 text-xs ${muted}`}>{sourceName.get(a.sourceId) ?? a.sourceId}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {t.affected.length > affected.length && <p className={`mt-2 text-xs ${muted}`}>{tr("threat.moreAffected", { count: t.affected.length - affected.length })}</p>}
              </div>
            )}

            {targets.size > 0 && (
              <form method="get" id="version" className="mt-4 space-y-2 rounded bg-zinc-50 p-3 dark:bg-zinc-900" aria-labelledby="version-title" data-testid="version-check">
                <h3 id="version-title" className="text-sm font-semibold">{tr("threat.versionCheck")}</h3>
                <div className="flex flex-wrap items-end gap-2">
                  <div>
                    <label htmlFor="vc-pkg" className="mb-1 block text-xs">{tr("threat.versionPackage")}</label>
                    <select id="vc-pkg" name="pkg" defaultValue={vPkg} className="max-w-xs rounded border border-zinc-300 bg-white px-2 py-1 text-sm dark:border-zinc-700 dark:bg-zinc-950">
                      {[...targets.entries()].map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="vc-v" className="mb-1 block text-xs">{tr("threat.versionInput")}</label>
                    <input id="vc-v" name="v" defaultValue={vVersion} required maxLength={100} placeholder="1.2.3" className="w-32 rounded border border-zinc-300 bg-transparent px-2 py-1 text-sm dark:border-zinc-700" />
                  </div>
                  <button className="rounded bg-zinc-900 px-3 py-1 text-sm text-white dark:bg-zinc-100 dark:text-zinc-900">{tr("threat.versionSubmit")}</button>
                </div>
                {check && target && (
                  <div role="status" className={`rounded px-3 py-2 text-sm ${check.status === "affected" ? "bg-red-100 text-red-900 dark:bg-red-950 dark:text-red-200" : check.status === "not_affected" ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200" : "bg-zinc-200 dark:bg-zinc-800"}`}>
                    {check.status === "affected"
                      ? tr("threat.versionAffected", { version: vVersion, pkg: target.label })
                      : check.status === "not_affected"
                        ? tr("threat.versionNotAffected", { version: vVersion, pkg: target.label })
                        : tr("threat.versionUnknown", { pkg: target.label })}
                    {check.status === "affected" && check.fixedIn && <> {tr("threat.versionFixedIn", { fixed: check.fixedIn })}</>}
                    {check.approximate && <span className="block text-xs">{tr("threat.versionApprox")}</span>}
                  </div>
                )}
              </form>
            )}
          </section>

          {(t.cwes.length > 0 || t.techniques.length > 0) && (
            <section className={card} aria-labelledby="weakness">
              <h2 id="weakness" className={h2}>{tr("threat.weakness")}</h2>
              <ul className="space-y-1 text-sm">
                {t.cwes.map(({ cwe }) => {
                  const owasp = owaspForCwe(cwe.id);
                  const name = cwe.name !== cwe.id ? cwe.name : cweName(cwe.id);
                  return (
                    <li key={cwe.id}>
                      <Link href={`/?cwe=${encodeURIComponent(cwe.id)}`} className="font-mono underline">{cwe.id}</Link>
                      {name && <> · {name}</>}
                      {owasp && (
                        <> · <Link href={`/?owasp=${owasp}`} className="underline">{owaspCategoryName(owasp, locale)}</Link></>
                      )}
                    </li>
                  );
                })}
              </ul>
              {t.techniques.length > 0 && (
                <>
                  <h3 className="mb-1 mt-3 text-sm font-semibold">{tr("threat.techniques")}</h3>
                  <ul className="text-sm">
                    {t.techniques.map(({ technique: x }) => <li key={x.id}><span className="font-mono">{x.id}</span> · {x.name} ({x.tactic})</li>)}
                  </ul>
                </>
              )}
            </section>
          )}

          {t.iocs.length > 0 && (
            <section className={card} aria-labelledby="iocs" data-testid="iocs">
              <h2 id="iocs" className={h2}>{tr("threat.iocs")}</h2>
              <p className={`mb-2 text-xs ${muted}`}>{tr("threat.iocsNotice")}</p>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className={`border-b border-zinc-200 text-xs uppercase dark:border-zinc-800 ${muted}`}>
                    <tr>{(["type", "value", "source", "lastSeen"] as const).map((c) => <th key={c} scope="col" className="py-1 pr-3">{tr(`threat.iocCols.${c}`)}</th>)}</tr>
                  </thead>
                  <tbody>
                    {t.iocs.map((i) => (
                      <tr key={`${i.sourceId}:${i.type}:${i.value}`} className="border-b border-zinc-100 dark:border-zinc-900">
                        <td className="py-1 pr-3">{i.type}</td>
                        <td className="break-all py-1 pr-3"><code>{defang(i.value, i.type)}</code></td>
                        <td className={`py-1 pr-3 text-xs ${muted}`}>{sourceName.get(i.sourceId) ?? i.sourceId}</td>
                        <td className="py-1 text-xs">{fmtDate(i.lastSeen, locale)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className={card} aria-labelledby="timeline">
            <h2 id="timeline" className={h2}>{tr("threat.timeline")}</h2>
            <ol className="relative space-y-3 border-l border-zinc-300 pl-4 text-sm dark:border-zinc-700">
              {t.timeline.map((e, i) => (
                <li key={i}>
                  <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full border border-white bg-zinc-400 dark:border-zinc-950" aria-hidden />
                  <time dateTime={e.at.toISOString()} className={`block text-xs ${muted}`}>{fmtDateTime(e.at, locale)}</time>
                  {tr(`threat.timelineKind.${e.kind}`)}
                  {e.note === "unverified" && <span className="text-red-700 dark:text-red-400"> ({tr("threat.unverified")})</span>}
                  {e.sourceId && <span className={muted}> · {sourceName.get(e.sourceId) ?? e.sourceId}</span>}
                </li>
              ))}
            </ol>
          </section>

          <section className={card} aria-labelledby="sources" data-testid="sources">
            <h2 id="sources" className={h2}>{tr("threat.sources", { count: t.reports.length })}</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className={`border-b border-zinc-200 text-xs uppercase dark:border-zinc-800 ${muted}`}>
                  <tr>{(["source", "tier", "id", "published", "fetched"] as const).map((c) => <th key={c} scope="col" className="py-1 pr-3">{tr(`threat.sourceCols.${c}`)}</th>)}</tr>
                </thead>
                <tbody>
                  {t.reports.map((r) => {
                    const url = safeHref(r.url);
                    return (
                      <tr key={`${r.sourceId}:${r.externalId}`} className="border-b border-zinc-100 dark:border-zinc-900">
                        <td className="py-1 pr-3">{r.source.name}</td>
                        <td className="py-1 pr-3">{r.source.tier} · {tr(`tier.${r.source.tier}`)}</td>
                        <td className="py-1 pr-3 font-mono text-xs">
                          {url ? <a href={url} rel="noopener noreferrer nofollow" target="_blank" className="underline">{r.externalId}</a> : r.externalId}
                        </td>
                        <td className="py-1 pr-3 text-xs">{fmtDate(r.publishedAt, locale)}</td>
                        <td className="py-1 text-xs">{fmtDateTime(r.fetchedAt, locale)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {t.references.length > 0 && (
            <section className={card} aria-labelledby="refs">
              <h2 id="refs" className={h2}>{tr("threat.references")}</h2>
              <ul className="space-y-1 text-sm">
                {t.references.slice(0, 100).map((r) => {
                  const url = safeHref(r.url);
                  return (
                    <li key={r.url} className="break-all">
                      <Tag>{tr(`threat.referenceKind.${r.kind}`)}</Tag>{" "}
                      {url ? <a href={url} rel="noopener noreferrer nofollow" target="_blank" className="underline">{hostOf(url)}</a> : <span>{r.url}</span>}
                      <span className={`text-xs ${muted}`}> {url ? url.replace(/^https?:\/\/[^/]+/, "").slice(0, 120) : ""}</span>
                    </li>
                  );
                })}
              </ul>
            </section>
          )}
        </div>

        <aside className="space-y-6">
          <section className={card} aria-labelledby="status">
            <h2 id="status" className={h2}>{tr("threat.status")}</h2>
            <ul className="space-y-2 text-sm">
              <li>
                {t.isKev ? <strong className="text-red-800 dark:text-red-300">{tr("threat.kev", { date: fmtDate(t.kevAddedAt, locale) })}</strong> : tr("threat.notKev")}
                {t.isKev && t.kevDueDate && <span className={`block text-xs ${muted}`}>{tr("threat.kevDue", { date: fmtDate(t.kevDueDate, locale) })}</span>}
                {t.kevRansomware && <span className="block text-xs text-purple-800 dark:text-purple-300">{tr("threat.kevRansomware")}</span>}
              </li>
              <li>{t.hasPublicExploit ? <strong>{tr("threat.exploitPublic")}</strong> : tr("threat.noExploit")}</li>
              <li>{t.hasPatch ? tr("threat.patch") : tr("threat.noPatch")}</li>
              <li>
                {t.epssScore != null ? tr("threat.epss", { score: fmtPercent(t.epssScore, locale, 2), pct: fmtPercent(t.epssPercentile, locale) }) : tr("threat.noEpss")}
                <span className={`block text-xs ${muted}`}>{tr("threat.epssHelp")}</span>
              </li>
              {cvss && (
                <li>
                  {tr("threat.cvss", { version: cvss.v })}: <strong>{cvss.score.toFixed(1)}</strong>
                  {cvss.vector && <span className="block break-all font-mono text-xs">{cvss.vector}</span>}
                </li>
              )}
            </ul>
          </section>

          <section className={card} aria-labelledby="scores" data-testid="scores">
            <h2 id="scores" className={h2}>{tr("threat.scores")}</h2>
            <div className="space-y-4">
              <div>
                <p className="text-sm font-medium">{tr("threat.priorityTotal", { band: t.priorityBand, score: t.priorityScore })}</p>
                <ScoreExplain summary={tr("priority.why")} steps={priorityBreakdown(t.priorityBand, t.priorityScore, t.priorityExplain)} total={t.priorityScore} />
              </div>
              <div>
                <p className="text-sm font-medium">{tr("threat.confidenceTotal", { label: tr(`confidence.${t.confidenceLabel}`), score: t.confidenceScore })}</p>
                <ScoreExplain summary={tr("confidence.why")} steps={readSteps(t.confidenceExplain)} total={t.confidenceScore} />
              </div>
            </div>
          </section>
        </aside>
      </div>
    </article>
  );
}
