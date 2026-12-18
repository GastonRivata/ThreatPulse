/** URL pública del sitio (SITE_URL); si no está, la del request. */
export function siteUrl(request?: { nextUrl: { origin: string } }): string {
  const env = process.env.SITE_URL?.replace(/\/+$/, "");
  if (env && /^https?:\/\//.test(env)) return env;
  return request?.nextUrl.origin ?? "http://localhost:3000";
}

/** Contenido generado con IA: se muestra salvo que AI_ENABLED=0 (el apagado vale para el worker y la web). */
export function aiVisible(): boolean {
  return !["0", "false", "no"].includes((process.env.AI_ENABLED ?? "").trim().toLowerCase());
}
