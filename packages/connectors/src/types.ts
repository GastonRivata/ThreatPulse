import type { EpssInput, NormalizedReport, SourceMeta } from "@threatpulse/core";
import type { HttpClient } from "./http.js";

export interface Logger {
  debug(obj: object | string, msg?: string): void;
  info(obj: object | string, msg?: string): void;
  warn(obj: object | string, msg?: string): void;
  error(obj: object | string, msg?: string): void;
}

export type Cursor = Record<string, unknown>;

export interface FetchContext {
  http: HttpClient;
  /** Último cursor guardado para la fuente (null en la primera corrida). */
  cursor: Cursor | null;
  /** "backfill" en la primera corrida: trae los últimos `backfillDays` días. */
  mode: "backfill" | "incremental";
  backfillDays: number;
  now: Date;
  env: Record<string, string | undefined>;
  log: Logger;
  signal: AbortSignal;
}

export interface FetchPage<Raw> {
  raw: Raw;
  /** Cursor a guardar cuando esta página quedó procesada. */
  cursor?: Cursor;
  httpStatus?: number;
}

export interface Rejected {
  reason: string;
  sample?: string;
}

export interface ParseResult<Item> {
  items: Item[];
  rejected: Rejected[];
}

export type ConnectorOutput = { kind: "report"; report: NormalizedReport } | { kind: "epss"; row: EpssInput };

export interface SourceConnector<Raw = unknown, Item = unknown> {
  meta: SourceMeta;
  /** Pide solo lo nuevo (cursor, ETag) y entrega páginas crudas. */
  fetch(ctx: FetchContext): AsyncIterable<FetchPage<Raw>>;
  /** Valida con zod. Nunca lanza por un ítem inválido: lo devuelve en `rejected`. */
  parse(raw: Raw): ParseResult<Item>;
  /** Lleva un ítem válido al formato común. */
  normalize(item: Item): ConnectorOutput[];
}

/** Valida cada elemento por separado, para que un ítem malo no tire el lote. */
export function parseEach<T>(
  list: unknown[],
  schema: { safeParse(v: unknown): { success: true; data: T } | { success: false; error: { issues: { path: PropertyKey[]; message: string }[] } } },
  idOf: (v: unknown) => string = () => "",
): ParseResult<T> {
  const items: T[] = [];
  const rejected: Rejected[] = [];
  for (const v of list) {
    const r = schema.safeParse(v);
    if (r.success) items.push(r.data);
    else {
      const issue = r.error.issues[0];
      rejected.push({ reason: issue ? `${issue.path.map(String).join(".")}: ${issue.message}` : "inválido", sample: idOf(v) });
    }
  }
  return { items, rejected };
}
