import { describe, expect, it } from "vitest";
import { csvCell, toCsv, toMarkdown, toStix, uuidv5 } from "@/lib/export";
import type { ThreatDetail } from "@/lib/threat-detail";

const d = (s: string) => new Date(s);
const threat = {
  id: "11111111-1111-4111-8111-111111111111", slug: "cve-2099-0001", type: "vulnerability", title: "RCE en demo | *peligro*",
  summaryTechnical: "Texto con <b>html</b>", severity: "critical", cvss31Score: 9.8, cvss31Vector: "CVSS:3.1/AV:N", cvss40Score: null, cvss40Vector: null,
  epssScore: 0.5, epssPercentile: 0.97, epssDate: d("2099-01-03"), isKev: true, kevAddedAt: d("2099-01-02"), kevDueDate: null, kevRansomware: false,
  kevRequiredAction: "Patch", hasPublicExploit: false, hasPatch: true, priorityBand: "P1", priorityScore: 90, priorityExplain: [], confidenceLabel: "confirmed",
  confidenceScore: 95, confidenceExplain: [], publishedAt: d("2099-01-01"), modifiedAt: null, firstSeenAt: d("2099-01-01"), updatedAt: d("2099-01-04"),
  identifiers: [{ scheme: "CVE", value: "CVE-2099-0001" }],
  reports: [{ sourceId: "nvd", externalId: "CVE-2099-0001", publisher: "nist", url: "https://nvd.nist.gov/x", title: "x", publishedAt: null, modifiedAt: null, fetchedAt: d("2099-01-01"), source: { name: "NVD", tier: "A" } }],
  affected: [{ sourceId: "osv", vendor: null, product: null, cpe: null, ecosystem: "PyPI", packageName: "demo", purl: null, language: "python", platforms: [], ranges: [{ type: "ECOSYSTEM", introduced: "0", fixed: "1.2.3" }], fixedVersions: ["1.2.3"] }],
  remediations: [{ kind: "upgrade", text: "Actualizar demo a 1.2.3", fixedVersion: "1.2.3", origin: "source", sourceUrl: null, sourceId: "osv" }],
  references: [{ url: "https://example.org/advisory", kind: "advisory", sourceId: "nvd" }],
  iocs: [
    { type: "url", value: "http://evil.example.com/a", sourceId: "x", firstSeen: null, lastSeen: null, confidence: 80 },
    { type: "sha256", value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sourceId: "x", firstSeen: null, lastSeen: null, confidence: null },
    { type: "domain", value: "it's.example.org", sourceId: "x", firstSeen: null, lastSeen: null, confidence: null },
  ],
  timeline: [], cwes: [{ cwe: { id: "CWE-94", name: "Code Injection" } }], techniques: [], tags: [],
} as unknown as ThreatDetail;

describe("exportaciones", () => {
  it("CSV escapa comillas y neutraliza fórmulas", () => {
    expect(csvCell('a "b", c')).toBe('"a ""b"", c"');
    expect(csvCell("=HYPERLINK(\"x\")")).toBe("\"'=HYPERLINK(\"\"x\"\")\"");
    expect(csvCell("-1+2")).toBe("'-1+2");
    expect(csvCell(null)).toBe("");
  });

  it("CSV lleva productos e IoCs desactivados", () => {
    const csv = toCsv(threat);
    expect(csv.split("\r\n")[0]).toMatch(/^threat_id,title,severity/);
    expect(csv).toContain("package,demo,PyPI,< 1.2.3,1.2.3,osv");
    expect(csv).toContain("hxxp://evil[.]example[.]com/a");
    expect(csv).not.toContain("http://evil.example.com");
  });

  it("Markdown escapa el título y desactiva IoCs", () => {
    const md = toMarkdown(threat, "https://tp.test");
    expect(md.split("\n")[0]).toBe("# CVE-2099-0001: RCE en demo \\| \\*peligro\\*");
    expect(md).toContain("\\<b\\>html\\</b\\>");
    expect(md).toContain("`hxxp://evil[.]example[.]com/a`");
    expect(md).toContain("https://tp.test/amenaza/cve-2099-0001");
  });

  it("STIX 2.1: ids determinísticos, patrones válidos y comillas escapadas", () => {
    const now = new Date("2099-02-01T00:00:00Z");
    const a = JSON.parse(toStix(threat, "https://tp.test", now));
    const b = JSON.parse(toStix(threat, "https://tp.test", now));
    expect(a).toEqual(b);
    const vuln = a.objects.find((o: { type: string }) => o.type === "vulnerability");
    expect(vuln.external_references).toContainEqual({ source_name: "cve", external_id: "CVE-2099-0001" });
    const patterns = a.objects.filter((o: { type: string }) => o.type === "indicator").map((o: { pattern: string }) => o.pattern);
    expect(patterns).toEqual([
      "[url:value = 'http://evil.example.com/a']",
      "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
      "[domain-name:value = 'it\\'s.example.org']",
    ]);
    expect(a.objects.filter((o: { type: string }) => o.type === "relationship")).toHaveLength(3);
  });

  it("uuidv5 coincide con el valor de referencia (RFC 4122, namespace URL)", () => {
    // uuid v5 de "https://example.com" en el namespace URL.
    expect(uuidv5("https://example.com")).toBe("4fd35a71-71ef-5a55-a9d9-aa75c889a6d0");
  });
});
