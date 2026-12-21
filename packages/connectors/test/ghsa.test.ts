import { describe, expect, it } from "vitest";
import { GHSA_URL, ghsaConnector, nextLink } from "../src/connectors/ghsa.js";
import { collect, ctxWith, fakeHttp, fixture, fixtureJson } from "./helpers.js";

describe("GitHub Advisory Database", () => {
  it("normaliza advisories reales de PyPI", () => {
    const { items, rejected } = ghsaConnector.parse(fixtureJson("ghsa-page.json"));
    expect(rejected).toEqual([]);
    expect(items).toHaveLength(2);
    const [out] = ghsaConnector.normalize(items[1]!);
    if (out?.kind !== "report") throw new Error("se esperaba un reporte");
    const r = out.report;
    expect(r.identifiers).toEqual([
      { scheme: "CVE", value: "CVE-2026-144411" },
      { scheme: "GHSA", value: "GHSA-8hwc-9vw4-p6q9" },
    ]);
    expect(r.affected).toEqual([
      { ecosystem: "PyPI", packageName: "hermes-agent", ranges: [{ type: "ECOSYSTEM", expression: ">= 0.20.1, < 0.21.1", fixed: "0.21.1" }], fixedVersions: ["0.21.1"] },
    ]);
    expect(r.claims.cvss31).toEqual({ score: 7.2, vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", by: "GitHub" });
    expect(r.claims.cvss40).toBeUndefined(); // GitHub devuelve score 0 y vector null
    expect(r.claims.severity).toBe("high");
    expect(r.claims.cwes).toEqual(["CWE-78", "CWE-862"]);
    expect(r.remediations?.[0]?.text).toContain("hermes-agent");
    expect(r.excerpt).not.toContain("###");
    expect(r.excerpt).toMatch(/^On a messaging gateway/);
    expect(r.references?.some((x) => x.kind === "patch")).toBe(true);
  });

  it("lee el cursor de paginación del header Link", () => {
    expect(nextLink('<https://api.github.com/advisories?after=Y3Vyc29y>; rel="next", <https://x>; rel="prev"')).toBe("https://api.github.com/advisories?after=Y3Vyc29y");
    expect(nextLink(null)).toBeNull();
  });

  it("pagina y guarda el updated_at más nuevo por tipo; manda el token si existe", async () => {
    const page2 = `${GHSA_URL}?after=abc`;
    const { http, calls } = fakeHttp((url) => {
      if (url.includes("type=reviewed") && !url.includes("after=")) return new Response(fixture("ghsa-page.json"), { headers: { link: `<${page2}>; rel="next"` } });
      return new Response("[]");
    });
    const pages = await collect(ghsaConnector.fetch(ctxWith(http, { env: { GITHUB_TOKEN: "t0k" } })));
    expect(pages).toHaveLength(3); // reviewed (2 páginas) + malware (1)
    expect(pages[1]?.cursor).toMatchObject({ reviewed: "2026-12-10T00:06:51Z" });
    expect(calls[0]?.headers.authorization).toBe("Bearer t0k");
    expect(calls[0]?.url).toContain("sort=updated&direction=asc");
    // Fecha sin milisegundos: GitHub responde 422 si los lleva.
    expect(decodeURIComponent(calls[0]!.url)).toMatch(/modified=>=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  });
});
