import { describe, expect, it } from "vitest";
import { scoreConfidence, scorePriority, type ReportForScoring } from "../src/scoring.js";

const r = (over: Partial<ReportForScoring>): ReportForScoring => ({
  sourceId: "nvd",
  sourceName: "NVD",
  tier: "A",
  publisher: "nist",
  claims: {},
  ...over,
});

describe("scoreConfidence", () => {
  it("parte de la base del mejor nivel", () => {
    const res = scoreConfidence([r({ tier: "C", sourceName: "Medio", publisher: "medio" })], { hasCve: false, isKev: false });
    expect(res.score).toBe(40);
    expect(res.label).toBe("unconfirmed");
  });

  it("suma corroboración independiente con tope de +20", () => {
    const reports = ["a", "b", "c", "d", "e"].map((p) => r({ publisher: p, sourceName: p }));
    const res = scoreConfidence(reports, { hasCve: false, isKev: false });
    expect(res.steps.find((s) => s.rule === "corroboration")?.delta).toBe(20);
    expect(res.score).toBe(90);
  });

  it("no cuenta dos veces al mismo publisher", () => {
    const res = scoreConfidence([r({ sourceId: "ghsa", publisher: "github" }), r({ sourceId: "osv", publisher: "github" })], { hasCve: false, isKev: false });
    expect(res.steps.some((s) => s.rule === "corroboration")).toBe(false);
  });

  it("KEV, advisory del fabricante y CVE suben el puntaje y se limita a 100", () => {
    const res = scoreConfidence(
      [r({ claims: { vendorAdvisory: true } }), r({ sourceId: "cisa-kev", publisher: "cisa", sourceName: "CISA KEV" })],
      { hasCve: true, isKev: true },
    );
    expect(res.score).toBe(100);
    expect(res.label).toBe("confirmed");
    expect(res.steps.map((s) => s.rule)).toEqual(["base_tier", "corroboration", "kev", "vendor_advisory", "cve_published"]);
  });

  it("solo nivel D queda topado en 35", () => {
    const reports = ["x", "y", "z"].map((p) => r({ tier: "D", publisher: p, sourceName: p, claims: { vendorAdvisory: true } }));
    const res = scoreConfidence(reports, { hasCve: true, isKev: true });
    expect(res.score).toBe(35);
    expect(res.label).toBe("unconfirmed");
    expect(res.steps.at(-1)?.rule).toBe("only_tier_d");
  });

  it("varios medios que citan lo mismo suman como una sola fuente", () => {
    const media = ["bleeping", "thn", "securityweek"].map((p) => r({ tier: "C", publisher: p, sourceName: p }));
    const onlyMedia = scoreConfidence(media, { hasCve: false, isKev: false });
    expect(onlyMedia.steps.some((s) => s.rule === "corroboration")).toBe(false);
    const withVendor = scoreConfidence([r({ publisher: "cisco", sourceName: "Cisco" }), ...media], { hasCve: false, isKev: false });
    expect(withVendor.steps.find((s) => s.rule === "corroboration")?.delta).toBe(8);
  });

  it("penaliza severidades contradictorias", () => {
    const res = scoreConfidence(
      [
        r({ claims: { cvss31: { score: 9.8, vector: "" } } }),
        r({ publisher: "github", claims: { cvss31: { score: 4.3, vector: "" } } }),
      ],
      { hasCve: false, isKev: false },
    );
    expect(res.steps.some((s) => s.rule === "contradiction")).toBe(true);
    expect(res.score).toBe(70 + 8 - 15);
  });

  it("un CVE rechazado queda en 5", () => {
    const res = scoreConfidence([r({ claims: { rejected: true } })], { hasCve: true, isKev: false });
    expect(res.score).toBe(5);
  });
});

describe("scorePriority", () => {
  it("KEV siempre queda por encima de un no-KEV", () => {
    const kevLow = scorePriority({ isKev: true, exploitedConfirmed: false, cvss: 4, epssPercentile: 0.1, hasPublicExploit: false });
    const best = scorePriority({
      isKev: false,
      exploitedConfirmed: false,
      cvss: 10,
      epssPercentile: 0.999,
      attackVector: "network",
      privilegesRequired: "none",
      userInteraction: "none",
      hasPublicExploit: true,
    });
    expect(kevLow.label).toBe("P1");
    expect(best.label).toBe("P2");
    expect(kevLow.score).toBeGreaterThan(best.score);
  });

  it("asigna P3 por CVSS alto y P4 al resto", () => {
    expect(scorePriority({ isKev: false, exploitedConfirmed: false, cvss: 7.5, hasPublicExploit: false }).label).toBe("P3");
    expect(scorePriority({ isKev: false, exploitedConfirmed: false, cvss: 5, epssPercentile: 0.2, hasPublicExploit: false }).label).toBe("P4");
  });

  it("los puntajes quedan dentro del rango de su banda", () => {
    const p = scorePriority({ isKev: true, exploitedConfirmed: false, cvss: 10, epssPercentile: 1, attackVector: "network", privilegesRequired: "none", userInteraction: "none", hasPublicExploit: true });
    expect(p.score).toBe(100);
    const q = scorePriority({ isKev: false, exploitedConfirmed: false, hasPublicExploit: false });
    expect(q.score).toBe(0);
  });
});
