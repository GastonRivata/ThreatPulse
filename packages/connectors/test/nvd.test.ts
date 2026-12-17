import { describe, expect, it } from "vitest";
import { NVD_URL, nvdConnector, nvdDate } from "../src/connectors/nvd.js";
import { collect, ctxWith, fakeHttp, fixtureJson } from "./helpers.js";

const report = (name: string) => {
  const { items, rejected } = nvdConnector.parse(fixtureJson(name));
  expect(rejected).toEqual([]);
  const [out] = nvdConnector.normalize(items[0]!);
  if (out?.kind !== "report") throw new Error("se esperaba un reporte");
  return out.report;
};

describe("NVD", () => {
  it("Log4Shell: CVSS primario de NVD, CWE, KEV, CPE con rangos y referencias con tipo", () => {
    const r = report("nvd-CVE-2021-44228.json");
    expect(r.identifiers).toEqual([{ scheme: "CVE", value: "CVE-2021-44228" }]);
    expect(r.claims.cvss31).toMatchObject({ score: 10, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" });
    expect(r.claims.cwes).toContain("CWE-502");
    expect(r.claims.exploited).toBe(true); // cisaExploitAdd
    const log4j = r.affected?.find((a) => a.vendor === "apache" && a.product === "log4j");
    expect(log4j?.ranges?.length).toBeGreaterThan(0);
    expect(log4j?.fixedVersions?.length).toBeGreaterThan(0);
    expect(r.references?.some((x) => x.kind === "exploit")).toBe(true);
    expect(r.title.startsWith("CVE-2021-44228: ")).toBe(true);
    expect(r.publishedAt?.toISOString()).toBe("2021-12-10T10:15:09.143Z");
  });

  it("CVE reciente aún sin analizar (Received) se ingiere con el CVSS secundario", () => {
    const r = report("nvd-CVE-2026-140117.json");
    expect(r.claims.extra?.vulnStatus).toBe("Received");
    expect(r.claims.cvss31?.score).toBe(4.3);
    expect(r.claims.rejected).toBe(false);
  });

  it("formatea fechas como pide NVD", () => {
    expect(nvdDate(new Date("2026-01-02T03:04:05.006Z"))).toBe("2026-01-02T03:04:05.006+00:00");
  });

  it("parte el backfill en ventanas de 120 días, pagina y manda la API key", async () => {
    const page = (total: number, start: number, n: number) =>
      new Response(JSON.stringify({ resultsPerPage: n, startIndex: start, totalResults: total, vulnerabilities: Array.from({ length: n }, () => ({})) }));
    const { http, calls } = fakeHttp((url) => {
      const start = Number(new URL(url).searchParams.get("startIndex"));
      return start === 0 ? page(3000, 0, 2000) : page(3000, 2000, 1000);
    });
    const pages = await collect(nvdConnector.fetch(ctxWith(http, { backfillDays: 150, env: { NVD_API_KEY: "k" } })));
    // 2 ventanas (120 + 30 días) × 2 páginas
    expect(calls).toHaveLength(4);
    expect(calls.every((c) => c.url.startsWith(NVD_URL) && c.headers.apiKey === "k")).toBe(true);
    expect(pages.at(-1)?.cursor).toMatchObject({ lastModEnd: "2026-12-17T23:00:00.000Z", complete: true });
    expect(pages[0]?.cursor).toBeUndefined();
  });
});
