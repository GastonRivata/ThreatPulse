const dtf = new Intl.DateTimeFormat("es-AR", { dateStyle: "medium", timeStyle: "short", timeZone: "America/Argentina/Buenos_Aires" });
const df = new Intl.DateTimeFormat("es-AR", { dateStyle: "medium", timeZone: "UTC" });

export const fmtDateTime = (d: Date | null | undefined) => (d ? dtf.format(d) : "—");
export const fmtDate = (d: Date | null | undefined) => (d ? df.format(d) : "—");

export function timeAgo(d: Date | null | undefined, now = new Date()): string {
  if (!d) return "nunca";
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  if (s < 60) return "hace segundos";
  if (s < 3600) return `hace ${Math.round(s / 60)} min`;
  if (s < 86400) return `hace ${Math.round(s / 3600)} h`;
  return `hace ${Math.round(s / 86400)} d`;
}
