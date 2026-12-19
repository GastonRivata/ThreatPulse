import { intervalMs } from "./interval.js";

/**
 * Margen para el modo "una pasada" (cron): una fuente cada 1 h que corrió hace 57 minutos
 * ya cuenta como vencida, así el horario del cron no la hace saltear una vuelta entera.
 */
export const DUE_SLACK_MS = 5 * 60_000;

/** ¿Le toca correr a una fuente con intervalo `every` cuya última corrida empezó en `lastStart`? */
export function isDue(every: string, lastStart: Date | null | undefined, now = new Date(), slackMs = DUE_SLACK_MS): boolean {
  if (!lastStart) return true;
  return now.getTime() - lastStart.getTime() >= intervalMs(every) - slackMs;
}

/** Corre tareas con concurrencia limitada; los errores de una no frenan a las demás. */
export async function runPool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<PromiseSettledResult<R>[]> {
  const out: PromiseSettledResult<R>[] = new Array(items.length);
  let next = 0;
  const lanes = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++;
      try {
        out[i] = { status: "fulfilled", value: await fn(items[i]!) };
      } catch (reason) {
        out[i] = { status: "rejected", reason };
      }
    }
  });
  await Promise.all(lanes);
  return out;
}
