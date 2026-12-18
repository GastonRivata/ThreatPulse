/** Texto plano para el tooltip "¿Por qué este puntaje?" (en la fase 2 pasa a un popover). */
const RULES: Record<string, string> = {
  base_tier: "Base por la mejor fuente",
  corroboration: "Confirmación de fuentes independientes",
  kev: "Figura en CISA KEV",
  vendor_advisory: "Advisory del fabricante o mantenedor",
  cve_published: "Tiene registro CVE",
  contradiction: "Datos contradictorios entre fuentes",
  only_tier_d: "Solo señales no verificadas (tope)",
  rejected: "CVE rechazado",
};

export function explainConfidence(steps: unknown): string {
  if (!Array.isArray(steps)) return "";
  return steps
    .map((s: { rule: string; delta: number; evidence?: string }) => `${s.delta >= 0 ? "+" : ""}${s.delta} ${RULES[s.rule] ?? s.rule}${s.evidence ? ` (${s.evidence})` : ""}`)
    .join("\n");
}
