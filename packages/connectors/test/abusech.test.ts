import { describe, expect, it } from "vitest";
import { familyKey, malwareBazaarConnector, threatFoxConnector, urlhausConnector } from "../src/connectors/abusech.js";
import { collect, ctxWith, fakeHttp, fixtureJson } from "./helpers.js";

// Sin clave de abuse.ch en el entorno de desarrollo: la muestra se armó a partir de la documentación de la API.
const sample = fixtureJson("threatfox-doc-sample.json");

describe("abuse.ch", () => {
  it("normaliza nombres de familia", () => {
    expect(familyKey("Agent Tesla")).toBe(familyKey("win.agent_tesla"));
    expect(familyKey("AgentTesla")).toBe("agenttesla");
  });

  it("ThreatFox agrupa IoCs por familia, valida y normaliza cada uno", () => {
    const { items, rejected } = threatFoxConnector.parse({ data: sample, day: "2026-12-17" });
    expect(rejected).toEqual([{ reason: "1 IoCs con formato inválido" }]);
    const tesla = items.find((g) => g.key === "agenttesla")!;
    expect(tesla.iocs.map((i) => [i.type, i.value])).toEqual([["ipv4", "198.51.100.7"], ["domain", "bad-domain.example"]]);
    expect(tesla.aliases).toEqual(["AgenTesla", "Negasteal"]);
    const lockbit = items.find((g) => g.key === "lockbit")!;
    expect(lockbit.ransomware).toBe(true);
    expect(lockbit.iocs.map((i) => i.value)).toEqual(["https://evil.example/gate.php", "d41d8cd98f00b204e9800998ecf8427e"]);

    const [out] = threatFoxConnector.normalize(lockbit);
    if (out?.kind !== "report") throw new Error("se esperaba un reporte");
    expect(out.report.threatType).toBe("ransomware");
    expect(out.report.identifiers).toEqual([{ scheme: "MALWARE", value: "lockbit" }]);
    expect(out.report.tags).toEqual([{ kind: "family", value: "LockBit", aliases: [] }]);
  });

  it("errores de la API se registran como rechazos", () => {
    expect(threatFoxConnector.parse({ data: { query_status: "unknown_auth_key" }, day: "d" }).rejected[0]!.reason).toMatch(/unknown_auth_key/);
    expect(urlhausConnector.parse({ data: "basura", day: "d" }).rejected).toHaveLength(1);
    expect(malwareBazaarConnector.parse({ data: { query_status: "no_results" }, day: "d" }).items).toEqual([]);
  });

  it("manda la clave en Auth-Key y nunca pide archivos a MalwareBazaar", async () => {
    const bodies: string[] = [];
    const { http, calls } = fakeHttp((_url, init) => {
      bodies.push(String(init?.body ?? ""));
      return new Response(JSON.stringify({ query_status: "ok", data: [] }));
    });
    await collect(malwareBazaarConnector.fetch(ctxWith(http, { env: { ABUSECH_AUTH_KEY: "k" } })));
    expect(calls[0]!.headers["Auth-Key"]).toBe("k");
    expect(bodies[0]).toBe("query=get_recent&selector=100");
    expect(bodies.join()).not.toMatch(/get_file/);
    expect(malwareBazaarConnector.meta.requiresKey).toBe(true);
  });
});
