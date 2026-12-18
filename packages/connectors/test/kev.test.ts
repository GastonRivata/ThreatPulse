import { describe, expect, it } from "vitest";
import { KEV_MIRROR_URL, KEV_URL, kevConnector } from "../src/connectors/kev.js";
import { collect, ctxWith, fakeHttp, fixture, fixtureJson } from "./helpers.js";

describe("CISA KEV", () => {
  const raw = fixtureJson("kev.json");

  it("parsea y normaliza el catálogo real", () => {
    const { items, rejected } = kevConnector.parse(raw);
    expect(rejected).toEqual([]);
    expect(items).toHaveLength(9);
    const log4j = items.find((i) => i.cveID === "CVE-2021-44228")!;
    const [out] = kevConnector.normalize(log4j);
    expect(out?.kind).toBe("report");
    if (out?.kind !== "report") return;
    const r = out.report;
    expect(r.identifiers).toEqual([{ scheme: "CVE", value: "CVE-2021-44228" }]);
    expect(r.claims.exploited).toBe(true);
    expect(r.claims.kev?.addedAt).toBe("2021-12-10");
    expect(r.claims.kev?.ransomware).toBe(true);
    expect(r.title).toMatch(/Log4j/);
    expect(r.remediations?.[0]?.kind).toBe("mitigation");
    expect(r.affected?.[0]).toMatchObject({ vendor: "Apache", product: "Log4j2" });
  });

  it("rechaza ítems inválidos sin tirar el lote", () => {
    const broken = { ...(raw as object), vulnerabilities: [{ cveID: "no-es-un-cve" }, ...(raw as { vulnerabilities: unknown[] }).vulnerabilities] };
    const { items, rejected } = kevConnector.parse(broken);
    expect(items).toHaveLength(9);
    expect(rejected).toHaveLength(1);
  });

  it("usa ETag y no produce páginas si no hubo cambios", async () => {
    const { http, calls } = fakeHttp(() => new Response(null, { status: 304 }));
    const pages = await collect(kevConnector.fetch(ctxWith(http, { cursor: { etag: '"abc"' }, mode: "incremental" })));
    expect(pages).toEqual([]);
    expect(calls[0]?.headers["if-none-match"]).toBe('"abc"');
  });

  it("cae al espejo de GitHub si el principal falla", async () => {
    const { http, calls } = fakeHttp((url) =>
      url === KEV_URL ? new Response("down", { status: 503 }) : new Response(fixture("kev.json"), { status: 200, headers: { etag: '"x"' } }),
    );
    const pages = await collect(kevConnector.fetch(ctxWith(http)));
    expect(pages).toHaveLength(1);
    expect(calls.some((c) => c.url === KEV_MIRROR_URL)).toBe(true);
    expect(pages[0]?.cursor).toMatchObject({ etag: '"x"' });
  });
});
