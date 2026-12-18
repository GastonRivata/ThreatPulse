import { describe, expect, it } from "vitest";
import { OSV_BUCKET, osvConnector, osvPublisher, parseModifiedLine } from "../src/connectors/osv.js";
import { collect, ctxWith, fakeHttp, fixture, fixtureJson } from "./helpers.js";

const report = (name: string) => {
  const { items, rejected } = osvConnector.parse([fixtureJson(name)]);
  expect(rejected).toEqual([]);
  const [out] = osvConnector.normalize(items[0]!);
  if (out?.kind !== "report") throw new Error("se esperaba un reporte");
  return out.report;
};

describe("OSV", () => {
  it("PYSEC: alias CVE primero, CVSS calculado desde el vector y versión corregida", () => {
    const r = report("osv-PYSEC-2026-2946.json");
    expect(r.identifiers[0]?.scheme).toBe("CVE");
    expect(r.identifiers.map((i) => i.scheme)).toEqual(expect.arrayContaining(["CVE", "GHSA", "PYSEC"]));
    expect(r.claims.cvss31?.score).toBeGreaterThan(0);
    expect(r.affected?.[0]?.ecosystem).toBe("PyPI");
    expect(r.claims.cvss31?.by).toBe("pypa");
  });

  it("Log4Shell vía OSV (Maven) da 10.0 y muchos paquetes afectados", () => {
    const r = report("osv-GHSA-jfh8-c2jp-5v3q.json");
    expect(r.claims.cvss31?.score).toBe(10);
    expect(r.affected?.some((a) => a.packageName === "org.apache.logging.log4j:log4j-core" && a.fixedVersions?.includes("2.15.0"))).toBe(true);
  });

  it("RUSTSEC de crate maliciosa se tipifica como malware con mitigación", () => {
    const r = report("osv-RUSTSEC-2026-0688.json");
    expect(r.threatType).toBe("malware");
    expect(r.remediations?.[0]?.kind).toBe("mitigation");
  });

  it("Go: ignora alias BIT y arma rangos introduced/fixed", () => {
    const r = report("osv-GO-2026-6609.json");
    expect(r.identifiers.some((i) => i.scheme === "BIT")).toBe(false);
    expect(r.affected?.[0]?.ranges?.some((x) => x.fixed)).toBe(true);
  });

  it("parsea el índice modified_id.csv", () => {
    const first = fixture("osv-PyPI-modified_id.csv").split("\n")[0]!;
    expect(parseModifiedLine(first)).toMatchObject({ id: expect.any(String), modified: expect.stringMatching(/^2026-/) });
    expect(parseModifiedLine("2024-01-01T00:00:00Z,PyPI/PYSEC-1")).toEqual({ modified: "2024-01-01T00:00:00Z", id: "PYSEC-1" });
    expect(osvPublisher("RUSTSEC-2026-1")).toBe("rustsec");
  });

  it("corta la lectura del índice al llegar al cursor y salta GHSA y MAL", async () => {
    const index = ["2026-12-17T10:00:00Z,PYSEC-NEW-1", "2026-12-17T09:00:00Z,GHSA-aaaa-bbbb-cccc", "2026-12-17T08:00:00Z,MAL-2026-1", "2026-12-16T00:00:00Z,PYSEC-OLD"].join("\n");
    const { http, calls } = fakeHttp((url) => {
      if (url === `${OSV_BUCKET}/PyPI/modified_id.csv`) return new Response(index);
      if (url.endsWith("/PyPI/PYSEC-NEW-1.json")) return new Response(fixture("osv-PYSEC-2026-2946.json"));
      return new Response("", { status: 404 });
    });
    const ctx = ctxWith(http, { mode: "incremental", cursor: Object.fromEntries(["npm", "PyPI", "Maven", "NuGet", "Go", "crates.io", "RubyGems", "Packagist", "Pub", "Hex", "SwiftURL", "GitHub Actions"].map((e) => [e, "2026-12-16T12:00:00Z"])) });
    const pages = await collect(osvConnector.fetch(ctx));
    const fetchedRecords = calls.filter((c) => c.url.endsWith(".json")).map((c) => c.url);
    expect(fetchedRecords).toEqual([`${OSV_BUCKET}/PyPI/PYSEC-NEW-1.json`]);
    const last = pages.at(-1)!;
    expect(last.cursor?.PyPI).toBe("2026-12-17T10:00:00Z");
  });
});
