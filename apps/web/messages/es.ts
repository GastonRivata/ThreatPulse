/** Textos de la interfaz. En la fase 2 se migra a next-intl con es/en. */
export const es = {
  appName: "ThreatPulse",
  nav: { threats: "Amenazas", sources: "Estado de fuentes" },
  severity: { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", none: "Ninguna", unknown: "Sin dato" },
  confidence: { confirmed: "Confirmada", probable: "Probable", unconfirmed: "Sin confirmar" },
  tier: { A: "Oficial", B: "Investigación", C: "Medios", D: "Señal temprana" },
  runStatus: { running: "En curso", success: "OK", partial: "Con rechazos", failed: "Falló", skipped: "Omitida" },
} as const;
