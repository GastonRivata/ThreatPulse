/** "15m" → 900000. Unidades: s, m, h, d. */
export function intervalMs(every: string): number {
  const m = /^(\d+)\s*([smhd])$/.exec(every.trim());
  if (!m) throw new Error(`Intervalo inválido: ${every}`);
  const n = Number(m[1]);
  return n * { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as "s" | "m" | "h" | "d"];
}
