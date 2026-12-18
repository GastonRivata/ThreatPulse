/** URL pública del sitio (SITE_URL); si no está, la del request. */
export function siteUrl(request?: { nextUrl: { origin: string } }): string {
  const env = process.env.SITE_URL?.replace(/\/+$/, "");
  if (env && /^https?:\/\//.test(env)) return env;
  return request?.nextUrl.origin ?? "http://localhost:3000";
}
