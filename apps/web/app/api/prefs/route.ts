import { NextResponse, type NextRequest } from "next/server";
import { isLocale, isTheme } from "@/i18n/config";
import { safeBackPath } from "@/lib/safe-path";

/** Guarda idioma o tema en una cookie y vuelve a la página. Funciona sin JavaScript. */
export async function POST(request: NextRequest) {
  const form = await request.formData();
  // Location relativa: el navegador vuelve al mismo origen desde el que envió el formulario.
  const res = new NextResponse(null, { status: 303, headers: { Location: safeBackPath(form.get("back")) } });
  const opts = { path: "/", maxAge: 60 * 60 * 24 * 365, sameSite: "lax" as const, httpOnly: true };
  const locale = form.get("locale");
  const theme = form.get("theme");
  if (isLocale(locale)) res.cookies.set("locale", locale, opts);
  if (isTheme(theme)) res.cookies.set("theme", theme, opts);
  return res;
}
