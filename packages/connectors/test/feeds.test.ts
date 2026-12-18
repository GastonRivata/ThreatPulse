import { beforeEach, describe, expect, it } from "vitest";
import { parseFeed } from "../src/feed.js";
import { FEEDS } from "../src/connectors/feed-sources.js";
import { classifyThreat, createFeedConnector, feedItemToReport } from "../src/connectors/feeds.js";
import { clearRobotsCache } from "../src/robots.js";
import { collect, ctxWith, fakeHttp, fixture } from "./helpers.js";

const cfgOf = (id: string) => FEEDS.find((f) => f.meta.id === id)!;
const reportsOf = (id: string, file: string) => {
  const cfg = cfgOf(id);
  const c = createFeedConnector(cfg);
  return parseFeed(fixture(file)).map((i) => feedItemToReport(cfg, c.meta, i));
};

describe("parseFeed", () => {
  it("lee RSS 2.0, Atom y RDF reales", () => {
    expect(parseFeed(fixture("feed-bleepingcomputer.xml"))).toHaveLength(15);
    expect(parseFeed(fixture("feed-certcc.xml"))).toHaveLength(3);
    expect(parseFeed(fixture("feed-debian.rdf"))).toHaveLength(5);
  });

  it("rechaza feeds con declaraciones ENTITY (XXE / billion laughs)", () => {
    const evil = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel><item><title>&a;</title></item></channel></rss>`;
    expect(() => parseFeed(evil)).toThrow(/ENTITY/);
  });

  it("el texto queda plano: sin HTML ni entidades", () => {
    for (const i of parseFeed(fixture("feed-certcc.xml"))) {
      expect(i.summary).not.toMatch(/<\/?[a-z][^>]*>/i);
      expect(i.summary).not.toMatch(/&(lt|gt|amp|#\d+);/);
    }
  });

  it("descarta enlaces que no sean http(s)", () => {
    const xml = `<rss><channel><item><title>x</title><link>javascript:alert(1)</link><guid>g1</guid></item></channel></rss>`;
    expect(parseFeed(xml)[0]?.link).toBeUndefined();
  });
});

describe("conector RSS genérico", () => {
  it("medios: solo resumen propio, nunca el texto de la nota", () => {
    const items = parseFeed(fixture("feed-bleepingcomputer.xml"));
    const reports = reportsOf("bleepingcomputer", "feed-bleepingcomputer.xml");
    const kept = reports.filter((r) => r !== null);
    expect(kept.length).toBeGreaterThan(5);
    expect(kept.length).toBeLessThan(items.length); // guías y notas sin amenaza concreta se descartan
    for (const r of kept) {
      expect(r!.excerpt).toMatch(/^BleepingComputer publicó una nota/);
      expect(r!.identifiers[0]!.scheme).toBe("REF");
      expect(r!.claims.vendorAdvisory).toBeUndefined();
    }
  });

  it("aviso de fabricante con CVE en el título: menciona el CVE y se marca como aviso oficial", () => {
    const reports = reportsOf("paloalto-psirt", "feed-paloalto.xml");
    const r = reports.find((x) => x?.title.startsWith("CVE-2026-0343"))!;
    expect(r.mentions).toEqual(["CVE-2026-0343"]);
    expect(r.claims.vendorAdvisory).toBe(true);
    expect(r.affected).toEqual([{ vendor: "Palo Alto Networks" }]);
    const bulletin = reports.find((x) => x?.identifiers[0]?.value === "PAN-SA-2026-0016")!;
    expect(bulletin.identifiers[0]!.scheme).toBe("PAN-SA");
  });

  it("CERT/CC usa VU# y saca los CVE del contenido", () => {
    const reports = reportsOf("cert-cc", "feed-certcc.xml");
    expect(reports.map((r) => r!.identifiers[0]!.value)).toEqual(["VU#234332", "VU#171529", "VU#690630"]);
    expect(reports[1]!.mentions).toEqual(["CVE-2026-79062"]);
    expect(reports[2]!.mentions!.length).toBeGreaterThanOrEqual(10);
  });

  it("Fortinet FG-IR, Debian DSA y CERT-EU", () => {
    expect(reportsOf("fortinet-psirt", "feed-fortinet.xml").find((r) => r!.identifiers[0]!.value === "FG-IR-26-297")!.mentions).toEqual(["CVE-2026-123158"]);
    expect(reportsOf("debian-dsa", "feed-debian.rdf")[0]!.identifiers[0]).toEqual({ scheme: "DSA", value: "DSA-6722-1" });
    const eu = reportsOf("cert-eu", "feed-certeu.xml");
    expect(eu.find((r) => r!.identifiers[0]!.value === "2026-023")!.mentions).toEqual(["CVE-2026-145693"]);
  });

  it("Chrome Releases: hasta 15 CVE por nota", () => {
    const [ext] = reportsOf("chrome-releases", "feed-chrome.xml");
    expect(ext!.mentions).toHaveLength(15);
    expect(ext!.mentions).toContain("CVE-2026-155242");
  });

  it("clasifica notas sin CVE por palabras clave", () => {
    expect(classifyThreat("LockBit ransomware hits hospital")).toBe("ransomware");
    expect(classifyThreat("Hostelworld data breach exposes guest bookings")).toBe("data_breach");
    expect(classifyThreat("New Android malware roots devices")).toBe("malware");
    expect(classifyThreat("Best VPN deals of the week")).toBeNull();
  });

  describe("fetch", () => {
    beforeEach(() => clearRobotsCache());
    const cfg = cfgOf("bleepingcomputer");
    const feed = fixture("feed-bleepingcomputer.xml");

    it("respeta robots.txt", async () => {
      const { http, calls } = fakeHttp((url) => (url.endsWith("/robots.txt") ? new Response("User-agent: *\nDisallow: /feed/\n") : new Response(feed)));
      await expect(collect(createFeedConnector(cfg).fetch(ctxWith(http)))).rejects.toThrow(/robots\.txt/);
      expect(calls.some((c) => c.url === cfg.url)).toBe(false);
    });

    it("usa ETag y no repite notas ya vistas", async () => {
      const { http, calls } = fakeHttp((url, init) => {
        if (url.endsWith("/robots.txt")) return new Response("", { status: 404 });
        if ((init?.headers as Record<string, string>)["if-none-match"] === '"v1"') return new Response(null, { status: 304 });
        return new Response(feed, { headers: { etag: '"v1"' } });
      });
      const c = createFeedConnector(cfg);
      const [page] = await collect(c.fetch(ctxWith(http)));
      expect(page!.raw.length).toBe(15);
      expect(page!.cursor).toMatchObject({ etag: '"v1"' });
      expect(await collect(c.fetch(ctxWith(http, { cursor: page!.cursor! })))).toEqual([]);
      expect(calls.filter((x) => x.url === cfg.url)).toHaveLength(2);
      const [again] = await collect(c.fetch(ctxWith(http, { cursor: { seen: (page!.cursor as { seen: string[] }).seen } })));
      expect(again!.raw).toEqual([]);
    });
  });
});
