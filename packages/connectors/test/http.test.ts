import { describe, expect, it } from "vitest";
import { gzipSync } from "node:zlib";
import { HttpClient, HttpError, ResponseTooLargeError, gunzipLimited, mapLimit } from "../src/http.js";
import { fakeHttp } from "./helpers.js";

describe("HttpClient", () => {
  it("reintenta ante 429 respetando Retry-After y luego responde", async () => {
    let n = 0;
    const waits: number[] = [];
    const fetchImpl = (async () => (++n < 3 ? new Response("", { status: 429, headers: { "retry-after": "2" } }) : new Response('{"ok":true}'))) as typeof fetch;
    const http = new HttpClient({ userAgent: "t", fetchImpl, sleep: async (ms) => void waits.push(ms) });
    const { data } = await http.json("https://x.test/");
    expect(data).toEqual({ ok: true });
    expect(waits).toEqual([2000, 2000]);
  });

  it("no reintenta un 404", async () => {
    const { http, calls } = fakeHttp(() => new Response("", { status: 404 }));
    await expect(http.request("https://x.test/")).rejects.toBeInstanceOf(HttpError);
    expect(calls).toHaveLength(1);
  });

  it("corta respuestas que superan el tope de tamaño", async () => {
    const { http } = fakeHttp(() => new Response("x".repeat(2000)));
    await expect(http.request("https://x.test/", { maxBytes: 1000 })).rejects.toBeInstanceOf(ResponseTooLargeError);
  });

  it("manda User-Agent y headers condicionales", async () => {
    const { http, calls } = fakeHttp(() => new Response("{}"));
    await http.request("https://x.test/", { etag: '"e"', lastModified: "Wed, 01 Jan 2025 00:00:00 GMT" });
    expect(calls[0]?.headers).toMatchObject({ "user-agent": "ThreatPulse-test", "if-none-match": '"e"', "if-modified-since": "Wed, 01 Jan 2025 00:00:00 GMT" });
  });

  it("respeta el límite de requests por ventana", async () => {
    const waits: number[] = [];
    const http = new HttpClient({ userAgent: "t", rateLimit: { max: 2, perMs: 1000 }, fetchImpl: (async () => new Response("{}")) as typeof fetch, sleep: async (ms) => { waits.push(ms); await new Promise((r) => setTimeout(r, ms)); } });
    await Promise.all([http.request("https://x/"), http.request("https://x/"), http.request("https://x/")]);
    expect(waits.length).toBeGreaterThan(0);
  });

  it("gunzip con tope de salida", () => {
    const bomb = gzipSync(Buffer.alloc(5_000_000));
    expect(() => gunzipLimited(bomb, 1_000_000)).toThrow();
    expect(gunzipLimited(gzipSync(Buffer.from("hola")), 100).toString()).toBe("hola");
  });

  it("mapLimit preserva el orden", async () => {
    expect(await mapLimit([3, 1, 2], 2, async (x) => x * 2)).toEqual([6, 2, 4]);
  });
});
