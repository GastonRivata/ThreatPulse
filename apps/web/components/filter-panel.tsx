import {
  ATTACK_VECTORS, ECOSYSTEMS, LANGUAGES, OWASP_2021_CATEGORIES, PLATFORMS, PRIORITY_BANDS, SEVERITY_FILTERS,
  SOURCE_TIERS, THREAT_TYPES, owaspCategoryName, type Filters, type FilterKey,
} from "@threatpulse/core";
import { useLocale, useTranslations } from "next-intl";

const input = "w-full rounded border border-zinc-300 bg-transparent px-2 py-1 text-sm dark:border-zinc-700";

function Group({ title, open, children }: { title: string; open: boolean; children: React.ReactNode }) {
  return (
    <details open={open} className="border-b border-zinc-200 py-2 dark:border-zinc-800">
      <summary className="cursor-pointer select-none py-1 text-sm font-medium">{title}</summary>
      <div className="space-y-3 pb-2 pt-2">{children}</div>
    </details>
  );
}

function Checks({ name, legend, options, selected }: { name: FilterKey; legend: string; options: [string, string][]; selected?: string[] }) {
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-zinc-700 dark:text-zinc-300">{legend}</legend>
      <div className="flex flex-wrap gap-x-3 gap-y-1">
        {options.map(([value, label]) => (
          <label key={value} className="flex items-center gap-1 text-sm">
            <input type="checkbox" name={name} value={value} defaultChecked={selected?.includes(value)} />
            {label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Radios({ name, legend, options, value }: { name: FilterKey; legend: string; options: [string, string][]; value?: string }) {
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-zinc-700 dark:text-zinc-300">{legend}</legend>
      <div className="flex flex-wrap gap-x-3 gap-y-1">
        {options.map(([v, label]) => (
          <label key={v || "any"} className="flex items-center gap-1 text-sm">
            <input type="radio" name={name} value={v} defaultChecked={(value ?? "") === v} />
            {label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Field({ name, label, hint, value, type = "text", ...rest }: { name: FilterKey; label: string; hint?: string; value?: string | number; type?: string } & React.InputHTMLAttributes<HTMLInputElement>) {
  const id = `f-${name}`;
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">{label}</label>
      <input id={id} name={name} type={type} defaultValue={value ?? ""} className={input} aria-describedby={hint ? `${id}-hint` : undefined} {...rest} />
      {hint && <p id={`${id}-hint`} className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">{hint}</p>}
    </div>
  );
}

export function FilterPanel({ f, sources }: { f: Filters; sources: { id: string; name: string }[] }) {
  const t = useTranslations("filters");
  const tt = useTranslations();
  const locale = useLocale();
  const n = (k: FilterKey) => t(`names.${k}`);
  const any = (...keys: FilterKey[]) => keys.some((k) => f[k] !== undefined);
  const yesNo: [string, string][] = [["", t("any")], ["yes", t("yes")], ["no", t("no")]];

  return (
    <div aria-label={t("title")}>
      <h2 className="text-sm font-semibold">{t("title")}</h2>
      <Group title={t("groups.product")} open={true}>
        <Checks name="lang" legend={n("lang")} options={Object.entries(LANGUAGES)} selected={f.lang} />
        <Checks name="eco" legend={n("eco")} options={Object.entries(ECOSYSTEMS).map(([k, v]) => [k, v.label])} selected={f.eco} />
        <Field name="pkg" label={n("pkg")} value={f.pkg} />
        <Field name="version" label={n("version")} value={f.version} hint={t("versionHint")} />
        <div className="grid grid-cols-2 gap-2">
          <Field name="vendor" label={n("vendor")} value={f.vendor} />
          <Field name="product" label={n("product")} value={f.product} />
        </div>
        <Checks name="platform" legend={n("platform")} options={PLATFORMS.map((p) => [p, t(`platforms.${p}`)])} selected={f.platform} />
      </Group>
      <Group title={t("groups.risk")} open={any("type", "sev", "cvssMin", "cvssMax", "epssMin", "epssMax", "prio")}>
        <Checks name="type" legend={n("type")} options={THREAT_TYPES.map((x) => [x, tt(`type.${x}`)])} selected={f.type} />
        <Checks name="sev" legend={n("sev")} options={SEVERITY_FILTERS.map((x) => [x, tt(`severity.${x}`)])} selected={f.sev} />
        <div className="grid grid-cols-2 gap-2">
          <Field name="cvssMin" label={n("cvssMin")} type="number" min={0} max={10} step={0.1} value={f.cvssMin} />
          <Field name="cvssMax" label={n("cvssMax")} type="number" min={0} max={10} step={0.1} value={f.cvssMax} />
          <Field name="epssMin" label={n("epssMin")} type="number" min={0} max={100} step={0.1} value={f.epssMin} />
          <Field name="epssMax" label={n("epssMax")} type="number" min={0} max={100} step={0.1} value={f.epssMax} />
        </div>
        <Checks name="prio" legend={n("prio")} options={PRIORITY_BANDS.map((x) => [x, x])} selected={f.prio} />
      </Group>
      <Group title={t("groups.exploitation")} open={true}>
        <Radios name="exploit" legend={`${n("exploit")} (${t("exploitHint")})`} options={yesNo} value={f.exploit} />
        <Radios name="kev" legend={n("kev")} options={yesNo} value={f.kev} />
        <Radios name="patch" legend={n("patch")} options={yesNo} value={f.patch} />
      </Group>
      <Group title={t("groups.weakness")} open={any("cwe", "owasp")}>
        <Field name="cwe" label={n("cwe")} value={f.cwe?.join(", ")} hint={t("cweHint")} />
        <Checks name="owasp" legend={n("owasp")} options={Object.keys(OWASP_2021_CATEGORIES).map((id) => [id, owaspCategoryName(id, locale)])} selected={f.owasp} />
      </Group>
      <Group title={t("groups.access")} open={any("av", "auth", "ui")}>
        <Checks name="av" legend={n("av")} options={ATTACK_VECTORS.map((x) => [x, t(`av.${x}`)])} selected={f.av} />
        <Radios name="auth" legend={n("auth")} options={[["", t("any")], ["none", t("authNone")], ["required", t("authRequired")]]} value={f.auth} />
        <Radios name="ui" legend={n("ui")} options={[["", t("any")], ["none", t("uiNone")], ["required", t("uiRequired")]]} value={f.ui} />
      </Group>
      <Group title={t("groups.intel")} open={any("attack", "actor", "family", "sector", "region")}>
        <p className="text-xs text-zinc-600 dark:text-zinc-400">{t("intelSoon")}</p>
        <Field name="attack" label={n("attack")} value={f.attack?.join(", ")} hint={t("attackHint")} />
        <div className="grid grid-cols-2 gap-2">
          <Field name="actor" label={n("actor")} value={f.actor} />
          <Field name="family" label={n("family")} value={f.family} />
          <Field name="sector" label={n("sector")} value={f.sector?.join(", ")} />
          <Field name="region" label={n("region")} value={f.region?.join(", ")} />
        </div>
      </Group>
      <Group title={t("groups.provenance")} open={any("source", "tier", "confMin")}>
        <Checks name="source" legend={n("source")} options={sources.map((s) => [s.id, s.name])} selected={f.source} />
        <Checks name="tier" legend={n("tier")} options={SOURCE_TIERS.map((x) => [x, `${x} · ${tt(`tier.${x}`)}`])} selected={f.tier} />
        <Field name="confMin" label={n("confMin")} type="number" min={0} max={100} step={1} value={f.confMin} />
      </Group>
      <Group title={t("groups.dates")} open={any("pubFrom", "pubTo", "updFrom", "updTo", "seenFrom", "seenTo", "rejected")}>
        <div className="grid grid-cols-2 gap-2">
          <Field name="pubFrom" label={n("pubFrom")} type="date" value={f.pubFrom} />
          <Field name="pubTo" label={n("pubTo")} type="date" value={f.pubTo} />
          <Field name="updFrom" label={n("updFrom")} type="date" value={f.updFrom} />
          <Field name="updTo" label={n("updTo")} type="date" value={f.updTo} />
          <Field name="seenFrom" label={n("seenFrom")} type="date" value={f.seenFrom} />
          <Field name="seenTo" label={n("seenTo")} type="date" value={f.seenTo} />
        </div>
        <label className="flex items-center gap-1 text-sm">
          <input type="checkbox" name="rejected" value="yes" defaultChecked={f.rejected === "yes"} /> {t("rejectedOnly")}
        </label>
      </Group>
    </div>
  );
}
