import { gunzipSync } from "node:zlib";
import type { Logger } from "./types.js";

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly url: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export class ResponseTooLargeError extends Error {
  constructor(readonly url: string, readonly limit: number) {
    super(`La respuesta de ${url} supera el límite de ${limit} bytes`);
    this.name = "ResponseTooLargeError";
  }
}

export interface HttpClientOptions {
  userAgent: string;
  timeoutMs?: number;
  maxBytes?: number;
  retries?: number;
  rateLimit?: { max: number; perMs: number };
  log?: Logger;
  signal?: AbortSignal;
  /** Para tests: reemplaza fetch y el reloj. */
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

export interface RequestOptions {
  headers?: Record<string, string>;
  etag?: string | null;
  lastModified?: string | null;
  maxBytes?: number;
  /** Rango de bytes, p. ej. "bytes=0-1048575". */
  range?: string;
  /** Códigos que no se consideran error (además de 2xx y 304). */
  allowStatus?: number[];
  /** Para APIs que consultan por POST (abuse.ch). Sin efectos: solo lectura. */
  method?: "GET" | "POST";
  body?: string;
}

export interface HttpResponse {
  status: number;
  url: string;
  headers: Headers;
  body: Buffer;
  notModified: boolean;
  etag: string | null;
  lastModified: string | null;
}

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Cliente HTTP compartido por todos los conectores:
 * User-Agent identificable, timeout, tope de tamaño, GET condicional,
 * límite de requests por ventana y reintentos con backoff ante 429/5xx.
 */
export class HttpClient {
  private readonly stamps: number[] = [];
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: HttpClientOptions) {
    this.sleep = opts.sleep ?? defaultSleep;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  setRateLimit(rateLimit: { max: number; perMs: number }) {
    this.opts.rateLimit = rateLimit;
  }

  private async throttle() {
    const rl = this.opts.rateLimit;
    if (!rl) return;
    for (;;) {
      const now = Date.now();
      while (this.stamps.length && now - this.stamps[0]! >= rl.perMs) this.stamps.shift();
      if (this.stamps.length < rl.max) {
        this.stamps.push(now);
        return;
      }
      await this.sleep(rl.perMs - (now - this.stamps[0]!) + 5);
    }
  }

  async request(url: string, o: RequestOptions = {}): Promise<HttpResponse> {
    const retries = this.opts.retries ?? 4;
    let attempt = 0;
    for (;;) {
      await this.throttle();
      try {
        const res = await this.once(url, o);
        return res;
      } catch (err) {
        const status = err instanceof HttpError ? err.status : 0;
        const retryable = status === 0 || status === 429 || status >= 500;
        if (!retryable || err instanceof ResponseTooLargeError || attempt >= retries || this.opts.signal?.aborted) throw err;
        const retryAfter = (err as { retryAfterMs?: number }).retryAfterMs;
        const backoff = retryAfter ?? Math.min(60_000, 2000 * 2 ** attempt) + Math.floor(Math.random() * 1000);
        this.opts.log?.warn({ url, status, attempt: attempt + 1, waitMs: backoff }, "reintentando request");
        await this.sleep(backoff);
        attempt++;
      }
    }
  }

  private async once(url: string, o: RequestOptions): Promise<HttpResponse> {
    const headers: Record<string, string> = {
      "user-agent": this.opts.userAgent,
      accept: "application/json, text/csv, application/xml;q=0.9, */*;q=0.5",
      ...o.headers,
    };
    if (o.etag) headers["if-none-match"] = o.etag;
    if (o.lastModified) headers["if-modified-since"] = o.lastModified;
    if (o.range) headers.range = o.range;

    const timeout = AbortSignal.timeout(this.opts.timeoutMs ?? 20_000);
    const signal = this.opts.signal ? AbortSignal.any([timeout, this.opts.signal]) : timeout;
    let res: Response;
    try {
      res = await this.fetchImpl(url, { method: o.method ?? "GET", body: o.body, headers, signal, redirect: "follow" });
    } catch (e) {
      throw new HttpError(`Error de red en ${url}: ${(e as Error).message}`, 0, url);
    }

    if (res.status === 304) {
      await res.body?.cancel();
      return { status: 304, url, headers: res.headers, body: Buffer.alloc(0), notModified: true, etag: o.etag ?? null, lastModified: o.lastModified ?? null };
    }
    if (!res.ok && !(o.allowStatus ?? []).includes(res.status)) {
      await res.body?.cancel();
      const err = new HttpError(`HTTP ${res.status} en ${url}`, res.status, url) as HttpError & { retryAfterMs?: number };
      const ra = res.headers.get("retry-after");
      if (ra) {
        const secs = Number(ra);
        const ms = Number.isFinite(secs) ? secs * 1000 : Date.parse(ra) - Date.now();
        if (ms > 0) err.retryAfterMs = Math.min(ms, 120_000);
      }
      throw err;
    }

    const limit = o.maxBytes ?? this.opts.maxBytes ?? 25 * 1024 * 1024;
    const declared = Number(res.headers.get("content-length") ?? "0");
    if (declared > limit) {
      await res.body?.cancel();
      throw new ResponseTooLargeError(url, limit);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > limit) {
          await reader.cancel();
          throw new ResponseTooLargeError(url, limit);
        }
        chunks.push(Buffer.from(value));
      }
    }
    return {
      status: res.status,
      url,
      headers: res.headers,
      body: Buffer.concat(chunks),
      notModified: false,
      etag: res.headers.get("etag"),
      lastModified: res.headers.get("last-modified"),
    };
  }

  async json<T = unknown>(url: string, o: RequestOptions = {}): Promise<{ data: T | null; res: HttpResponse }> {
    const res = await this.request(url, { ...o, headers: { accept: "application/json", ...o.headers } });
    if (res.notModified) return { data: null, res };
    return { data: JSON.parse(res.body.toString("utf8")) as T, res };
  }

  /**
   * Lee un archivo de texto línea por línea y corta la descarga cuando `onLine` devuelve false.
   * Sirve para índices ordenados del más nuevo al más viejo (OSV modified_id.csv).
   */
  async streamLines(url: string, onLine: (line: string) => boolean, o: { maxBytes?: number } = {}): Promise<{ bytes: number; stoppedEarly: boolean }> {
    await this.throttle();
    const controller = new AbortController();
    const timeout = AbortSignal.timeout((this.opts.timeoutMs ?? 20_000) * 3);
    const signal = AbortSignal.any([controller.signal, timeout, ...(this.opts.signal ? [this.opts.signal] : [])]);
    const res = await this.fetchImpl(url, { headers: { "user-agent": this.opts.userAgent }, signal });
    if (!res.ok || !res.body) throw new HttpError(`HTTP ${res.status} en ${url}`, res.status, url);
    const limit = o.maxBytes ?? 200 * 1024 * 1024;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let bytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > limit) throw new ResponseTooLargeError(url, limit);
        buf += decoder.decode(value, { stream: true });
        let nl: number;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          if (line && !onLine(line)) {
            controller.abort();
            return { bytes, stoppedEarly: true };
          }
        }
      }
      if (buf.trim()) onLine(buf.trim());
      return { bytes, stoppedEarly: false };
    } finally {
      reader.releaseLock();
    }
  }
}

/** Descomprime gzip con tope de salida (protege contra bombas de compresión). */
export function gunzipLimited(buf: Buffer, maxOutputBytes = 200 * 1024 * 1024): Buffer {
  return gunzipSync(buf, { maxOutputLength: maxOutputBytes });
}

/** Ejecuta `fn` sobre `items` con concurrencia limitada, preservando el orden. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  });
  await Promise.all(workers);
  return out;
}
