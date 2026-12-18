export interface ExplainStep {
  rule: string;
  delta: number;
  evidence?: string;
}

/** Lee los pasos guardados por el worker (JSON) descartando lo que no tenga la forma esperada. */
export function readSteps(value: unknown): ExplainStep[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((s) =>
    s && typeof s === "object" && typeof (s as ExplainStep).rule === "string" && typeof (s as ExplainStep).delta === "number"
      ? [{ rule: (s as ExplainStep).rule, delta: (s as ExplainStep).delta, evidence: typeof (s as ExplainStep).evidence === "string" ? (s as ExplainStep).evidence : undefined }]
      : [],
  );
}

/** Todas las fuentes son de nivel D (rumores, PoCs sin verificar): se muestra como señal temprana. */
export const isEarlySignal = (confidenceExplain: unknown) => readSteps(confidenceExplain).some((s) => s.rule === "only_tier_d");

export const BAND_FLOOR: Record<string, number> = { P1: 75, P2: 50, P3: 25, P4: 0 };

/** Pasos de prioridad con el piso de la banda explícito, para que la suma cierre con el puntaje. */
export function priorityBreakdown(band: string, score: number, value: unknown): ExplainStep[] {
  const steps = readSteps(value);
  const out: ExplainStep[] = [];
  for (const s of steps) {
    if (s.rule.startsWith("band_")) {
      out.push({ ...s, delta: BAND_FLOOR[band] ?? 0 });
    } else if (s.delta !== 0 || s.rule !== "within_exploit") out.push(s);
  }
  const sum = Math.round(out.reduce((a, s) => a + s.delta, 0));
  if (out.length && sum !== score) out.push({ rule: "rounding", delta: score - sum });
  return out;
}
