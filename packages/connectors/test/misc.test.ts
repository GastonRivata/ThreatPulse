import { describe, expect, it } from "vitest";
import { parseCsv, csvObjects } from "../src/csv.js";
import { isAllowedByRules, parseRobots } from "../src/robots.js";
import { EXPLOITDB_INDEX_URL, exploitDbConnector } from "../src/connectors/exploitdb.js";
import { githubPocConnector } from "../src/connectors/github-poc.js";
import { collect, ctxWith, fakeHttp, fixture, fixtureJson } from "./helpers.js";

describe("robots.txt", () => {
  const rules = parseRobots(["User-agent: *", "Disallow: /private", "Allow: /private/feed", "", "User-agent: OtroBot", "Disallow: /"].join("\n"));
  it("gana la regla más específica", () => {
    expect(isAllowedByRules(rules, "/feed")).toBe(true);
    expect(isAllowedByRules(rules, "/private/x")).toBe(false);
    expect(isAllowedByRules(rules, "/private/feed.xml")).toBe(true);
  });
  it("usa el grupo propio si existe", () => {
    const own = parseRobots("User-agent: *\nDisallow: /\n\nUser-agent: ThreatPulse\nDisallow: /admin\n");
    expect(isAllowedByRules(own, "/feed")).toBe(true);
    expect(isAllowedByRules(own, "/admin/x")).toBe(false);
  });
});

describe("CSV", () => {
  it("maneja comillas, comas y saltos de línea dentro de campos", () => {
    expect(parseCsv('a,b\n"x, y","línea 1\nlínea 2"\n')).toEqual([["a", "b"], ["x, y", "línea 1\nlínea 2"]]);
    expect(csvObjects('id,n\n1,"a ""b"""\n')).toEqual([{ id: "1", n: 'a "b"' }]);
  });
});

describe("Exploit-DB", () => {
  const index = fixture("exploitdb-index.csv");

  it("solo metadatos: enlace a la página, nunca al archivo del exploit", () => {
    const { items, rejected } = exploitDbConnector.parse(csvObjects(index));
    expect(rejected).toEqual([]);
    const out = items.flatMap((i) => exploitDbConnector.normalize(i));
    expect(out).toHaveLength(4); // la fila sin CVE no genera reporte
    for (const o of out) {
      if (o.kind !== "report") throw new Error("se esperaba un reporte");
      const r = o.report;
      expect(r.attachOnly).toBe(true);
      expect(r.claims.publicExploit).toBe(true);
      expect(r.url).toMatch(/^https:\/\/www\.exploit-db\.com\/exploits\/\d+$/);
      expect(JSON.stringify(r)).not.toMatch(/exploits\/[a-z]+\/.*\.(py|txt|rb|c)/);
    }
    const php = out.find((o) => o.kind === "report" && o.report.externalId === "EDB-52704");
    expect(php?.kind === "report" && php.report.mentions).toEqual(["CVE-2026-109618", "CVE-2026-109619"]);
  });

  it("fetch filtra filas sin CVE y usa ETag", async () => {
    const { http } = fakeHttp((url, init) => {
      expect(url).toBe(EXPLOITDB_INDEX_URL);
      if ((init?.headers as Record<string, string>)["if-none-match"]) return new Response(null, { status: 304 });
      return new Response(index, { headers: { etag: '"e1"' } });
    });
    const [page] = await collect(exploitDbConnector.fetch(ctxWith(http)));
    expect(page!.raw).toHaveLength(4);
    expect(page!.cursor).toEqual({ etag: '"e1"' });
    expect(await collect(exploitDbConnector.fetch(ctxWith(http, { cursor: page!.cursor! })))).toEqual([]);
  });
});

describe("PoCs en GitHub (nivel D)", () => {
  const items = fixtureJson<{ items: unknown[] }>("github-poc-search.json").items;

  it("solo metadatos, marcados como PoC sin verificar y colgados de CVEs existentes", () => {
    const { items: repos, rejected } = githubPocConnector.parse(items);
    expect(rejected).toEqual([]);
    const out = repos.flatMap((r) => githubPocConnector.normalize(r));
    expect(out.length).toBe(5);
    for (const o of out) {
      if (o.kind !== "report") throw new Error("se esperaba un reporte");
      expect(o.report.claims.unverifiedPoc).toBe(true);
      expect(o.report.claims.publicExploit).toBeUndefined();
      expect(o.report.attachOnly).toBe(true);
      expect(o.report.excerpt).toMatch(/sin verificar/);
    }
    expect(githubPocConnector.meta.tier).toBe("D");
  });

  it("ignora forks", () => {
    const [repo] = githubPocConnector.parse(items).items;
    expect(githubPocConnector.normalize({ ...repo!, fork: true })).toEqual([]);
  });

  it("busca por año y guarda el cursor al final", async () => {
    const { http, calls } = fakeHttp(() => new Response(JSON.stringify({ items })));
    const pages = await collect(githubPocConnector.fetch(ctxWith(http)));
    expect(calls).toHaveLength(2);
    expect(decodeURIComponent(calls[0]!.url)).toContain("CVE-2026- in:name");
    expect(pages.at(-1)!.cursor).toEqual({ since: "2026-12-17T23:00:00.000Z" });
  });
});
