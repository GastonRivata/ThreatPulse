import { describe, expect, it } from "vitest";
import { csafSchema, csafToReports } from "../src/csaf.js";
import { CSAF_PROVIDERS, createCsafConnector } from "../src/connectors/csaf.js";
import { collect, ctxWith, fakeHttp, fixture, fixtureJson } from "./helpers.js";

const doc = (name: string) => csafSchema.parse(fixtureJson(name));
const provider = (id: string) => CSAF_PROVIDERS.find((p) => p.meta.id === id)!;

describe("CSAF", () => {
  it("Microsoft: un reporte por vulnerabilidad, con CVSS, CWE, rangos y remediación legible", () => {
    const [r, ...rest] = csafToReports(doc("csaf-msrc.json"), { idScheme: "MSRC" });
    expect(rest).toEqual([]);
    expect(r!.externalId).toBe("msrc_CVE-2026-109500#CVE-2026-109500");
    expect(r!.identifiers).toEqual([{ scheme: "CVE", value: "CVE-2026-109500" }]);
    expect(r!.claims).toMatchObject({ vendorAdvisory: true, patchAvailable: true, cwes: ["CWE-122"], cvss31: { score: 7.5 } });
    expect(r!.claims.exploited).toBeFalsy();
    expect(r!.affected![0]).toMatchObject({ vendor: "Microsoft", product: "Microsoft Office 365 for Mac", fixedVersions: ["16.115.26110837"] });
  });

  it("Red Hat: un documento con varios CVE; los productos salen de los arreglados si no hay afectados", () => {
    const reports = csafToReports(doc("csaf-redhat.json"), { idScheme: "RHSA" });
    expect(reports).toHaveLength(3);
    expect(new Set(reports.map((r) => r.externalId.split("#")[0]))).toEqual(new Set(["RHSA-2026:99169"]));
    expect(reports[0]!.affected!.length).toBeGreaterThan(0);
  });

  it("Siemens: rangos de versión por producto", () => {
    const [r] = csafToReports(doc("csaf-siemens-ssa-579716.json"), { idScheme: "SSA" });
    expect(r!.affected![0]).toMatchObject({ product: "Mendix Runtime V10", ranges: [{ expression: "<10.24.30" }] });
  });

  it("descarta documentos que no cumplen el esquema", () => {
    const c = createCsafConnector(provider("msrc"));
    const { items, rejected } = c.parse({ url: "https://x/y.json", doc: { document: { title: 1 } } });
    expect(items).toEqual([]);
    expect(rejected[0]!.reason).toMatch(/CSAF inválido/);
  });

  it("changes.csv: baja solo lo nuevo desde el cursor, del más viejo al más nuevo", async () => {
    const p = provider("msrc");
    const csv = fixture("csaf-msrc-changes.csv");
    const firstLine = csv.split("\n")[0]!;
    const { http, calls } = fakeHttp((url) => (url.endsWith("changes.csv") ? new Response(csv) : new Response(fixture("csaf-msrc.json"))));
    // Cursor justo antes de la fecha más nueva del índice.
    const newest = /"([^"]+)"\s*$/.exec(firstLine)![1]!;
    const since = new Date(Date.parse(newest) - 1000).toISOString();
    const pages = await collect(createCsafConnector(p).fetch(ctxWith(http, { mode: "incremental", cursor: { since } })));
    const docCalls = calls.filter((c) => !c.url.endsWith("changes.csv"));
    expect(pages.length).toBe(docCalls.length);
    expect(pages.length).toBeGreaterThan(0);
    expect(pages.every((pg) => (pg.cursor as { since: string }).since > since)).toBe(true);
    expect(docCalls.every((c) => c.url.startsWith("https://msrc.microsoft.com/csaf/advisories/"))).toBe(true);
  });

  it("ROLIE de Siemens y un documento roto que no frena al resto", async () => {
    const { http } = fakeHttp((url) => {
      if (url.endsWith("ssa-feed-tlp-white.json")) return new Response(fixture("csaf-siemens-rolie.json"));
      if (url.includes("579716")) return new Response(fixture("csaf-siemens-ssa-579716.json"));
      return new Response("no es json", { status: 200 });
    });
    const c = createCsafConnector(provider("siemens-prodcert"));
    const pages = await collect(c.fetch(ctxWith(http, { backfillDays: 3650 })));
    expect(pages).toHaveLength(3);
    const parsed = pages.map((pg) => c.parse(pg.raw));
    expect(parsed.filter((x) => x.items.length === 1)).toHaveLength(1);
    expect(parsed.filter((x) => x.rejected.length === 1)).toHaveLength(2);
  });
});
