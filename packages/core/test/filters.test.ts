import { describe, expect, it } from "vitest";
import { countActiveFilters, parseFilters, serializeFilters, withFilter } from "../src/filters.js";
import { cwesForOwasp, owaspForCwe } from "../src/owasp.js";

describe("filtros en la URL", () => {
  it("ida y vuelta del criterio de aceptación", () => {
    const qs = "lang=python&eco=PyPI&kev=yes&cvssMin=7&sort=priority";
    const { filters, invalid } = parseFilters(new URLSearchParams(qs));
    expect(invalid).toEqual([]);
    expect(filters).toEqual({ lang: ["python"], eco: ["PyPI"], kev: "yes", cvssMin: 7, sort: "priority" });
    expect(serializeFilters(filters)).toBe("lang=python&eco=PyPI&cvssMin=7&kev=yes&sort=priority");
  });
  it("ignora parámetros inválidos de a uno", () => {
    const { filters, invalid } = parseFilters({ cvssMin: "once", sev: "critical,altisima", q: "log4j", foo: "bar" });
    expect(filters).toEqual({ q: "log4j" });
    expect(invalid.sort()).toEqual(["cvssMin", "sev"]);
  });
  it("acepta listas repetidas o separadas por coma", () => {
    expect(parseFilters(new URLSearchParams("eco=npm&eco=PyPI")).filters.eco).toEqual(["npm", "PyPI"]);
    expect(parseFilters({ type: "malware,ransomware" }).filters.type).toEqual(["malware", "ransomware"]);
  });
  it("withFilter reinicia la página y borra valores vacíos", () => {
    const f = withFilter({ page: 3, eco: ["npm"] }, "eco", []);
    expect(f).toEqual({});
    expect(countActiveFilters({ q: "x", sort: "cvss", page: 2 })).toBe(1);
  });
});

describe("OWASP Top 10 2021", () => {
  it("mapea CWEs conocidos", () => {
    expect(owaspForCwe("CWE-79")).toBe("A03");
    expect(owaspForCwe("CWE-918")).toBe("A10");
    expect(owaspForCwe("CWE-22")).toBe("A01");
    expect(cwesForOwasp("A03")).toContain("CWE-89");
  });
});
