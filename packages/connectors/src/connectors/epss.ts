import { normalizeCve, type EpssInput, type SourceMeta } from "@threatpulse/core";
import { z } from "zod";
import { gunzipLimited } from "../http.js";
import { type ConnectorOutput, type FetchContext, type FetchPage, type ParseResult, type Rejected, type SourceConnector } from "../types.js";

/** CSV diario completo publicado por FIRST (hosting de Empirical Security; el dominio anterior queda como respaldo). */
export const EPSS_CSV_URLS = [
  "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
  "https://epss.cyentia.com/epss_scores-current.csv.gz",
];
const CHUNK = 10_000;

export interface EpssChunk {
  date: string;
  modelVersion?: string;
  lines: string[];
}

const rowSchema = z.object({
  cve: z.string().refine((v) => normalizeCve(v) !== null),
  score: z.number().min(0).max(1),
  percentile: z.number().min(0).max(1),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});

/** Primera línea: "#model_version:v2025.03.14,score_date:2025-03-15T00:00:00+0000" */
export function parseEpssHeader(line: string): { modelVersion?: string; date?: string } {
  const out: { modelVersion?: string; date?: string } = {};
  for (const part of line.replace(/^#/, "").split(",")) {
    const [k, v] = part.split(":");
    if (k === "model_version" && v) out.modelVersion = v;
    if (k === "score_date" && v) out.date = part.slice("score_date:".length, "score_date:".length + 10);
  }
  return out;
}

export function splitEpssCsv(text: string): EpssChunk[] {
  const lines = text.split(/\r?\n/).filter(Boolean);
  const header = lines[0]?.startsWith("#") ? parseEpssHeader(lines.shift()!) : {};
  if (lines[0]?.startsWith("cve,")) lines.shift();
  const date = header.date ?? new Date().toISOString().slice(0, 10);
  const chunks: EpssChunk[] = [];
  for (let i = 0; i < lines.length; i += CHUNK) chunks.push({ date, modelVersion: header.modelVersion, lines: lines.slice(i, i + CHUNK) });
  return chunks;
}

const meta: SourceMeta = {
  id: "epss",
  name: "FIRST EPSS",
  homepage: "https://www.first.org/epss/",
  termsUrl: "https://www.first.org/epss/user-guide",
  kind: "csv",
  tier: "A",
  baseTrust: 70,
  publisher: "first",
  every: "6h",
  rateLimit: { max: 1, perMs: 1000 },
  attribution: "EPSS: Jacobs, Romanosky et al., FIRST.org (https://www.first.org/epss)",
};

export const epssConnector: SourceConnector<EpssChunk, EpssInput> = {
  meta,

  async *fetch(ctx: FetchContext): AsyncIterable<FetchPage<EpssChunk>> {
    let res;
    let lastErr: unknown;
    for (const url of EPSS_CSV_URLS) {
      try {
        res = await ctx.http.request(url, { etag: typeof ctx.cursor?.etag === "string" ? ctx.cursor.etag : null, maxBytes: 40 * 1024 * 1024 });
        break;
      } catch (err) {
        lastErr = err;
        ctx.log.warn({ url, err: (err as Error).message }, "EPSS: falló una URL, pruebo la siguiente");
      }
    }
    if (!res) throw lastErr;
    if (res.notModified) return;
    const text = gunzipLimited(res.body, 300 * 1024 * 1024).toString("utf8");
    const chunks = splitEpssCsv(text);
    const date = chunks[0]?.date;
    if (date && ctx.cursor?.scoreDate === date) {
      ctx.log.info({ date }, "EPSS sin cambios desde la última corrida");
      return;
    }
    for (let i = 0; i < chunks.length; i++) {
      yield { raw: chunks[i]!, httpStatus: res.status, cursor: i === chunks.length - 1 ? { scoreDate: date, etag: res.etag, modelVersion: chunks[i]!.modelVersion } : undefined };
    }
  },

  parse(chunk: EpssChunk): ParseResult<EpssInput> {
    const items: EpssInput[] = [];
    const rejected: Rejected[] = [];
    for (const line of chunk.lines) {
      const [cve, epss, percentile] = line.split(",");
      const r = rowSchema.safeParse({ cve, score: Number(epss), percentile: Number(percentile), date: chunk.date });
      if (r.success) items.push({ ...r.data, cve: normalizeCve(r.data.cve)! });
      else rejected.push({ reason: "fila EPSS inválida", sample: line.slice(0, 80) });
    }
    return { items, rejected };
  },

  normalize(row: EpssInput): ConnectorOutput[] {
    return [{ kind: "epss", row }];
  },
};

/** Respuesta de la API https://api.first.org/data/v1/epss (para consultas puntuales). */
export const epssApiSchema = z.object({
  status: z.string(),
  total: z.number(),
  data: z.array(z.object({ cve: z.string(), epss: z.string(), percentile: z.string(), date: z.string() })),
});

export function epssRowsFromApi(raw: unknown): EpssInput[] {
  const parsed = epssApiSchema.parse(raw);
  return parsed.data.map((d) => ({ cve: d.cve, score: Number(d.epss), percentile: Number(d.percentile), date: d.date }));
}
