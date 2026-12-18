import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AuthError } from "next-auth";
import { getTranslations } from "next-intl/server";
import { signIn } from "@/auth";
import { currentUser } from "@/lib/session";
import { safeBackPath } from "@/lib/safe-path";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("auth"))("title"), robots: { index: false } };
}

async function login(formData: FormData) {
  "use server";
  const back = safeBackPath(formData.get("volver"));
  try {
    await signIn("credentials", { email: formData.get("email"), password: formData.get("password"), redirectTo: back === "/" ? "/mis" : back });
  } catch (err) {
    // signIn redirige lanzando una excepción de Next: hay que dejarla pasar.
    if (err instanceof AuthError) {
      const code = (err as AuthError & { code?: string }).code === "too_many" ? "too_many" : "invalid";
      redirect(`/ingresar?error=${code}&volver=${encodeURIComponent(back)}`);
    }
    throw err;
  }
}

export default async function LoginPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const back = safeBackPath(sp.volver);
  if (await currentUser()) redirect(back === "/" ? "/mis" : back);
  const t = await getTranslations("auth");
  const error = sp.error === "too_many" ? t("tooMany") : sp.error ? t("invalid") : null;
  const configured = Boolean(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD_HASH && process.env.AUTH_SECRET);
  const field = "mt-1 block w-full rounded border border-zinc-300 bg-white px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900";

  return (
    <div className="mx-auto max-w-sm space-y-4 py-6">
      <h1 className="text-xl font-semibold">{t("title")}</h1>
      <p className="text-sm text-zinc-700 dark:text-zinc-300">{t("intro")}</p>
      {!configured && <p role="alert" className="rounded border border-amber-500 p-3 text-sm">{t("notConfigured")}</p>}
      {error && <p role="alert" data-testid="login-error" className="rounded border border-red-600 p-3 text-sm text-red-800 dark:text-red-300">{error}</p>}
      <form action={login} className="space-y-3">
        <input type="hidden" name="volver" value={back} />
        <label className="block text-sm">
          {t("email")}
          <input name="email" type="email" autoComplete="username" required maxLength={200} className={field} />
        </label>
        <label className="block text-sm">
          {t("password")}
          <input name="password" type="password" autoComplete="current-password" required maxLength={200} className={field} />
        </label>
        <button type="submit" className="w-full rounded bg-zinc-900 px-3 py-2 text-sm font-medium text-white hover:bg-zinc-700 dark:bg-zinc-100 dark:text-zinc-900">{t("submit")}</button>
      </form>
    </div>
  );
}
