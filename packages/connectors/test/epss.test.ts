import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { EPSS_CSV_URLS, epssConnector, epssRowsFromApi, parseEpssHeader, splitEpssCsv } from "../src/connectors/epss.js";
import { collect, ctxWith, fakeHttp, fixtureJson } from "./helpers.js";

const gz = readFileSync(fileURLToPath(new URL("./fixtures/epss-sample.csv.gz", import.meta.url)));

describe("EPSS", () => {
  it("lee la cabecera del CSV diario real", () => {
    const text = gunzipSync(gz).toString();
    expect(parseEpssHeader(text.split("\n")[0]!)).toEqual({ modelVersion: "v2026.06.15", date: "2026-12-17" });
    const chunks = splitEpssCsv(text);
    const { items, rejected } = epssConnector.parse(chunks[0]!);
    expect(rejected).toEqual([]);
    expect(items.find((i) => i.cve === "CVE-2021-44228")).toEqual({ cve: "CVE-2021-44228", score: 0.99999, percentile: 1, date: "2026-12-17" });
    expect(epssConnector.normalize(items[0]!)[0]?.kind).toBe("epss");
  });

  it("descarta filas inválidas", () => {
    const { items, rejected } = epssConnector.parse({ date: "2026-12-17", lines: ["CVE-2021-44228,0.5,0.9", "basura,2,3"] });
    expect(items).toHaveLength(1);
    expect(rejected).toHaveLength(1);
  });

  it("no reprocesa el mismo día", async () => {
    const { http } = fakeHttp(() => new Response(gz));
    const pages = await collect(epssConnector.fetch(ctxWith(http, { mode: "incremental", cursor: { scoreDate: "2026-12-17" } })));
    expect(pages).toEqual([]);
  });

  it("si la URL principal falla usa la de respaldo", async () => {
    const { http } = fakeHttp((url) => (url === EPSS_CSV_URLS[0] ? new Response("", { status: 404 }) : new Response(gz)));
    const pages = await collect(epssConnector.fetch(ctxWith(http)));
    expect(pages).toHaveLength(1);
    expect(pages[0]?.cursor).toMatchObject({ scoreDate: "2026-12-17", modelVersion: "v2026.06.15" });
  });

  it("parsea la respuesta real de la API de FIRST", () => {
    const rows = epssRowsFromApi(fixtureJson("epss-api.json"));
    expect(rows.find((r) => r.cve === "CVE-2023-4863")?.percentile).toBeCloseTo(0.99979);
  });
});
