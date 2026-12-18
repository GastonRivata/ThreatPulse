const TZ = "America/Argentina/Buenos_Aires";
const tag = (locale: string) => (locale === "en" ? "en-US" : "es-AR");

export const fmtDateTime = (d: Date | null | undefined, locale = "es") =>
  d ? new Intl.DateTimeFormat(tag(locale), { dateStyle: "medium", timeStyle: "short", timeZone: TZ }).format(d) : "—";
/** Fechas sin hora (publicación, KEV): se muestran en UTC para no correr el día. */
export const fmtDate = (d: Date | null | undefined, locale = "es") =>
  d ? new Intl.DateTimeFormat(tag(locale), { dateStyle: "medium", timeZone: "UTC" }).format(d) : "—";
export const fmtNumber = (n: number, locale = "es") => n.toLocaleString(tag(locale));
export const fmtPercent = (p: number | null | undefined, locale = "es", digits = 1) =>
  p == null ? "—" : `${(p * 100).toLocaleString(tag(locale), { minimumFractionDigits: digits, maximumFractionDigits: digits })} %`;

export function timeAgo(d: Date | null | undefined, now = new Date(), locale = "es"): string {
  if (!d) return locale === "en" ? "never" : "nunca";
  const rtf = new Intl.RelativeTimeFormat(tag(locale), { numeric: "auto" });
  const s = Math.round((d.getTime() - now.getTime()) / 1000);
  const a = Math.abs(s);
  if (a < 60) return rtf.format(s, "second");
  if (a < 3600) return rtf.format(Math.round(s / 60), "minute");
  if (a < 86400) return rtf.format(Math.round(s / 3600), "hour");
  return rtf.format(Math.round(s / 86400), "day");
}

/** Solo enlaces http(s): nunca javascript:, data:, etc. */
export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : undefined;
  } catch {
    return undefined;
  }
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}
