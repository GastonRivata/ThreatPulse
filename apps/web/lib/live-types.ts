/** Tipos compartidos entre el servidor SSE y los componentes del navegador. */
export interface LiveThreat {
  slug: string;
  title: string;
  type: string;
  severity: string;
  priorityBand: string;
  priorityScore: number;
  confidenceLabel: string;
  isKev: boolean;
  firstSeenAt: string;
}

export type LiveEvent =
  | { id: string; kind: "threat"; reason: "new" | "kev"; threat: LiveThreat }
  | { id: string; kind: "source"; sourceId: string; status: string; created: number; updated: number };

