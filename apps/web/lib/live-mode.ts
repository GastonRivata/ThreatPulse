/**
 * Cómo recibe la web los eventos en vivo:
 * - "sse": una conexión abierta por pestaña; el servidor consulta la base cada 3 s mientras haya alguien.
 *   Ideal con un servidor propio.
 * - "poll": el navegador pregunta cada LIVE_POLL_SECONDS (120) y solo con la pestaña visible. En serverless
 *   (Vercel) evita funciones abiertas durante horas y deja que la base gratuita se duerma.
 * Por defecto "poll" si detecta Vercel y "sse" en el resto.
 */
export function liveMode(): "sse" | "poll" {
  const v = process.env.LIVE_MODE?.trim();
  if (v === "sse" || v === "poll") return v;
  return process.env.VERCEL ? "poll" : "sse";
}

export function livePollSeconds(): number {
  const n = Number(process.env.LIVE_POLL_SECONDS ?? 120);
  return Number.isFinite(n) && n >= 15 ? Math.round(n) : 120;
}
