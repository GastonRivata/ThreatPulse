import { describe, expect, it } from "vitest";
import { canonicalQuery } from "@/lib/views";

describe("vistas guardadas", () => {
  it("acepta una query string, una ruta o un enlace completo, y quita página y orden", () => {
    expect(canonicalQuery("eco=PyPI&kev=yes")).toBe(canonicalQuery("/?kev=yes&eco=PyPI"));
    expect(canonicalQuery("eco=PyPI&kev=yes")).toContain("eco=PyPI");
    expect(canonicalQuery("?eco=npm&page=3&sort=cvss")).toBe("eco=npm");
    expect(canonicalQuery("https://threatpulse.example/?sev=critical,high")).toBe("sev=critical%2Chigh");
    expect(canonicalQuery("  ")).toBe("");
    expect(canonicalQuery("sev=nada&foo=1")).toBe("");
  });
});
