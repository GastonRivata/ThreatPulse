import { getTranslations } from "next-intl/server";

export const card = "rounded-lg border border-zinc-200 p-4 dark:border-zinc-800";
export const field = "mt-1 block w-full rounded border border-zinc-300 bg-white px-2.5 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-900";
export const button = "rounded bg-zinc-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-zinc-700 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-300";
export const subtle = "rounded border border-zinc-300 px-2 py-1 text-xs hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-900";
export const muted = "text-zinc-600 dark:text-zinc-400";

/** Aviso de resultado de una acción (?ok= / ?error=), con textos fijos: nunca muestra lo que vino en la URL. */
export async function Flash({ sp }: { sp: Record<string, string | string[] | undefined> }) {
  const t = await getTranslations("mine.flash");
  const ok = typeof sp.ok === "string" && t.has(`ok.${sp.ok}`) ? t(`ok.${sp.ok}`) : null;
  const error = typeof sp.error === "string" ? (t.has(`error.${sp.error}`) ? t(`error.${sp.error}`) : t("error.generic")) : null;
  if (!ok && !error) return null;
  return (
    <p role={error ? "alert" : "status"} data-testid="flash" className={`rounded border p-3 text-sm ${error ? "border-red-600 text-red-800 dark:text-red-300" : "border-emerald-600 text-emerald-800 dark:text-emerald-300"}`}>
      {error ?? ok}
    </p>
  );
}
