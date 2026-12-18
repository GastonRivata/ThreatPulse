import { describe, expect, it } from "vitest";
import { parseCvssVector, severityFromScore } from "../src/cvss.js";
import { defang, refang } from "../src/defang.js";
import { extractCves, identifierFromId, sortIdentifiers } from "../src/identifiers.js";
import { normalizeEcosystem, fromGhsaEcosystem, platformsFrom, primaryLanguage } from "../src/ecosystems.js";
import { firstSentence, toPlainText } from "../src/text.js";

describe("cvss", () => {
  it("severidad por puntaje", () => {
    expect(severityFromScore(9.8)).toBe("critical");
    expect(severityFromScore(7)).toBe("high");
    expect(severityFromScore(6.9)).toBe("medium");
    expect(severityFromScore(0.1)).toBe("low");
    expect(severityFromScore(null)).toBe("unknown");
  });
  it("desglosa vectores 3.1 y 4.0", () => {
    const v3 = parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H");
    expect(v3).toMatchObject({ version: "3.1", attackVector: "network", privilegesRequired: "none", userInteraction: "required" });
    const v4 = parseCvssVector("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
    expect(v4).toMatchObject({ version: "4.0", attackVector: "local", privilegesRequired: "low", userInteraction: "passive" });
  });
});

describe("identificadores", () => {
  it("extrae CVEs de texto libre", () => {
    expect(extractCves("Parche para cve-2024-3094 y CVE-2021-44228; CVE-2021-44228 otra vez")).toEqual(["CVE-2024-3094", "CVE-2021-44228"]);
  });
  it("reconoce esquemas", () => {
    expect(identifierFromId("GHSA-JFH8-C2JP-5V3Q")).toEqual({ scheme: "GHSA", value: "GHSA-jfh8-c2jp-5v3q" });
    expect(identifierFromId("PYSEC-2021-19")).toEqual({ scheme: "PYSEC", value: "PYSEC-2021-19" });
    expect(identifierFromId("cve-2023-4863")).toEqual({ scheme: "CVE", value: "CVE-2023-4863" });
  });
  it("pone el CVE primero", () => {
    expect(sortIdentifiers([{ scheme: "GHSA", value: "GHSA-x" }, { scheme: "CVE", value: "CVE-1" }])[0]?.scheme).toBe("CVE");
  });
});

describe("defang", () => {
  it("desactiva URLs, dominios, IPs y correos", () => {
    expect(defang("https://malo.example.com/x.php")).toBe("hxxps://malo[.]example[.]com/x[.]php");
    expect(defang("10.0.0.1")).toBe("10[.]0[.]0[.]1");
    expect(defang("a@b.com")).toBe("a[@]b[.]com");
    expect(defang("d41d8cd98f00b204e9800998ecf8427e", "md5")).toBe("d41d8cd98f00b204e9800998ecf8427e");
  });
  it("refang es el inverso", () => {
    expect(refang(defang("http://x.y/z"))).toBe("http://x.y/z");
  });
});

describe("ecosistemas", () => {
  it("normaliza nombres de GHSA y OSV", () => {
    expect(fromGhsaEcosystem("pip")).toBe("PyPI");
    expect(fromGhsaEcosystem("rust")).toBe("crates.io");
    expect(normalizeEcosystem("pypi")).toBe("PyPI");
    expect(normalizeEcosystem("Debian:12")).toBe("Debian:12");
    expect(primaryLanguage("Packagist")).toBe("php");
  });
  it("deduce plataformas", () => {
    expect(platformsFrom({ cpe: "cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*" })).toContain("windows");
    expect(platformsFrom({ cpe: "cpe:2.3:o:fortinet:fortios:7.0.0:*:*:*:*:*:*:*" })).toContain("network");
    expect(platformsFrom({ ecosystem: "Ubuntu:22.04:LTS" })).toEqual(["linux"]);
  });
});

describe("texto", () => {
  it("quita HTML y scripts", () => {
    expect(toPlainText("<p>Hola <b>mundo</b></p><script>alert(1)</script>")).toBe("Hola mundo");
  });
  it("toma la primera oración", () => {
    expect(firstSentence("Un desbordamiento en X permite RCE. Detalles abajo.")).toBe("Un desbordamiento en X permite RCE");
  });
});

import { cvss3BaseScore } from "../src/cvss.js";
describe("cvss3BaseScore", () => {
  it("coincide con puntajes publicados por NVD", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")).toBe(10); // Log4Shell
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")).toBe(8.8); // CVE-2023-4863
    expect(cvss3BaseScore("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")).toBe(5.5);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).toBe(6.1); // XSS típico
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBe(0);
    expect(cvss3BaseScore("CVSS:4.0/AV:N")).toBeNull();
  });
});

import { guessIocType, normalizeIoc } from "../src/iocs.js";
import { plainTitle, toPlainText } from "../src/text.js";

describe("IoCs", () => {
  it("valida y normaliza, aceptando valores desactivados", () => {
    expect(normalizeIoc("domain", "Evil[.]Example[.]com.")).toBe("evil.example.com");
    expect(normalizeIoc("url", "hxxp://evil[.]example[.]com/a")).toBe("http://evil.example.com/a");
    expect(normalizeIoc("url", "javascript:alert(1)")).toBeNull();
    expect(normalizeIoc("ipv4", "203.0.113.7:443")).toBe("203.0.113.7");
    expect(normalizeIoc("ipv4", "999.1.1.1")).toBeNull();
    expect(normalizeIoc("sha256", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")).toMatch(/^e3b0/);
    expect(normalizeIoc("md5", "xyz")).toBeNull();
  });
  it("adivina el tipo", () => {
    expect(guessIocType("1.2.3.4")).toBe("ipv4");
    expect(guessIocType("hxxps://a.example.com/x")).toBe("url");
    expect(guessIocType("d41d8cd98f00b204e9800998ecf8427e")).toBe("md5");
    expect(guessIocType("bad.example.org")).toBe("domain");
  });
});

describe("texto", () => {
  it("decodifica entidades sin reconstruir etiquetas ejecutables", () => {
    expect(toPlainText("It&#8217;s &quot;ok&quot; &amp; fine&#x2026;")).toBe("It’s \"ok\" & fine…");
    expect(toPlainText("&lt;script&gt;alert(1)&lt;/script&gt;")).toBe("<script>alert(1)</script>");
    expect(toPlainText("a&#0;b")).toBe("a b");
    expect(plainTitle("<b>Hola</b>\n  mundo")).toBe("Hola mundo");
  });
});
