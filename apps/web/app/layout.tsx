import type { Metadata } from "next";
import { liveMode, livePollSeconds } from "@/lib/live-mode";
import Link from "next/link";
import { cookies, headers } from "next/headers";
import { NextIntlClientProvider } from "next-intl";
import { getLocale, getTranslations } from "next-intl/server";
import { isTheme, LOCALES, THEMES } from "@/i18n/config";
import { signOut } from "@/auth";
import { currentUser } from "@/lib/session";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("app");
  return { title: { default: t("name"), template: `%s · ${t("name")}` }, description: t("description") };
}

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const [locale, t, cookieStore, h, user] = await Promise.all([getLocale(), getTranslations(), cookies(), headers(), currentUser()]);
  const themeCookie = cookieStore.get("theme")?.value;
  const theme = isTheme(themeCookie) ? themeCookie : "system";
  const back = h.get("x-url") ?? "/";

  return (
    <html lang={locale} data-theme={theme}>
      <body data-live-mode={liveMode()} data-live-poll={livePollSeconds()} className="min-h-screen bg-white text-zinc-900 antialiased dark:bg-zinc-950 dark:text-zinc-100">
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-10 focus:rounded focus:bg-white focus:px-3 focus:py-2 dark:focus:bg-zinc-900">
          {t("app.skip")}
        </a>
        <NextIntlClientProvider>
          <header className="border-b border-zinc-200 dark:border-zinc-800">
            <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
              <nav className="flex items-center gap-6" aria-label={t("nav.main")}>
                <Link href="/" className="font-semibold tracking-tight">{t("app.name")}</Link>
                <Link href="/" className="text-sm text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">{t("nav.threats")}</Link>
                <Link href="/panel" className="text-sm text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">{t("nav.dashboard")}</Link>
                <Link href="/fuentes" className="text-sm text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">{t("nav.sources")}</Link>
                {user && <Link href="/mis" className="text-sm text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-white">{t("nav.mine")}</Link>}
              </nav>
              <form method="post" action="/api/prefs" className="ml-auto flex flex-wrap items-center gap-3 text-xs">
                <input type="hidden" name="back" value={back} />
                <fieldset className="flex items-center gap-1">
                  <legend className="sr-only">{t("locale.label")}</legend>
                  {LOCALES.map((l) => (
                    <button key={l} name="locale" value={l} aria-pressed={l === locale} lang={l}
                      className="rounded px-2 py-1 aria-pressed:bg-zinc-200 aria-pressed:font-semibold dark:aria-pressed:bg-zinc-800">
                      {t(`locale.${l}`)}
                    </button>
                  ))}
                </fieldset>
                <fieldset className="flex items-center gap-1">
                  <legend className="sr-only">{t("theme.label")}</legend>
                  {THEMES.map((th) => (
                    <button key={th} name="theme" value={th} aria-pressed={th === theme}
                      className="rounded px-2 py-1 aria-pressed:bg-zinc-200 aria-pressed:font-semibold dark:aria-pressed:bg-zinc-800">
                      {t(`theme.${th}`)}
                    </button>
                  ))}
                </fieldset>
              </form>
              {user ? (
                <form action={async () => { "use server"; await signOut({ redirectTo: "/" }); }}>
                  <button type="submit" className="text-xs underline-offset-2 hover:underline" title={user.email}>{t("auth.logout")}</button>
                </form>
              ) : (
                <Link href="/ingresar" className="text-xs underline-offset-2 hover:underline">{t("auth.login")}</Link>
              )}
            </div>
          </header>
          <main id="main" className="mx-auto max-w-7xl px-4 py-6">{children}</main>
          <footer className="mx-auto max-w-7xl px-4 py-8 text-xs text-zinc-600 dark:text-zinc-400">
            <p>{t("footer.nvd")}</p>
            <p>{t("footer.epss")}</p>
            <p className="mt-2"><Link href="/desarrolladores" className="underline">{t("footer.api")}</Link></p>
          </footer>
        </NextIntlClientProvider>
      </body>
    </html>
  );
}
