import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { HttpClient } from "../src/http.js";
import type { FetchContext, Logger } from "../src/types.js";

export const fixture = (name: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), "utf8");
export const fixtureJson = <T = unknown>(name: string) => JSON.parse(fixture(name)) as T;

export const silentLog: Logger = { debug() {}, info() {}, warn() {}, error() {} };

type Route = (url: string, init?: RequestInit) => Response | Promise<Response>;

/** Cliente HTTP con fetch simulado: cada test define qué responde cada URL. */
export function fakeHttp(route: Route) {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, headers: (init?.headers ?? {}) as Record<string, string> });
    return route(url, init);
  }) as typeof fetch;
  const http = new HttpClient({ userAgent: "ThreatPulse-test", fetchImpl, sleep: async () => {}, log: silentLog });
  return { http, calls };
}

export function ctxWith(http: HttpClient, over: Partial<FetchContext> = {}): FetchContext {
  return {
    http,
    cursor: null,
    mode: "backfill",
    backfillDays: 30,
    now: new Date("2026-12-17T23:00:00Z"),
    env: {},
    log: silentLog,
    signal: new AbortController().signal,
    ...over,
  };
}

export async function collect<T>(it: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const x of it) out.push(x);
  return out;
}
