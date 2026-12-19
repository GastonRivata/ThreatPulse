import { describe, expect, it } from "vitest";
import { assertPublicHost, isPrivateIp, buildMessage, channelConfigSchemas, channelLabel, decryptJson, encryptJson } from "@threatpulse/db";

const SECRET = "x".repeat(40);

describe("canales de alerta", () => {
  it("cifra la configuración y detecta manipulaciones", () => {
    const enc = encryptJson({ botToken: "123456:abc" }, SECRET);
    expect(enc).not.toContain("123456");
    expect(decryptJson(enc, SECRET)).toEqual({ botToken: "123456:abc" });
    const parts = enc.split(".");
    parts[3] = parts[3]!.slice(0, -2) + (parts[3]!.endsWith("AA") ? "BB" : "AA");
    expect(() => decryptJson(parts.join("."), SECRET)).toThrow();
    expect(() => decryptJson(enc, "y".repeat(40))).toThrow();
    expect(() => encryptJson({}, "corto")).toThrow(/AUTH_SECRET/);
  });

  it("valida cada tipo de canal", () => {
    expect(channelConfigSchemas.slack.safeParse({ url: "https://hooks.slack.com/services/T/B/x" }).success).toBe(true);
    expect(channelConfigSchemas.slack.safeParse({ url: "https://evil.example/hooks.slack.com" }).success).toBe(false);
    expect(channelConfigSchemas.discord.safeParse({ url: "https://discord.com/api/webhooks/1/abc" }).success).toBe(true);
    expect(channelConfigSchemas.discord.safeParse({ url: "https://discord.com/otra" }).success).toBe(false);
    expect(channelConfigSchemas.webhook.safeParse({ url: "http://example.org/hook" }).success).toBe(false);
    expect(channelConfigSchemas.webhook.safeParse({ url: "https://user:pw@example.org/hook" }).success).toBe(false);
    expect(channelConfigSchemas.telegram.safeParse({ botToken: "1234567:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1", chatId: "-100123" }).success).toBe(true);
    expect(channelLabel("email", { to: "gaston@example.org" })).toBe("ga…@example.org");
  });

  it("bloquea webhooks hacia la red interna", async () => {
    for (const url of ["https://127.0.0.1/x", "https://10.1.2.3/x", "https://192.168.0.10/x", "https://169.254.169.254/latest", "https://[::1]/x", "https://localhost/x"]) {
      await expect(assertPublicHost(url, false)).rejects.toThrow(/interna/);
    }
    await expect(assertPublicHost("https://8.8.8.8/x", false)).resolves.toBeUndefined();
  });

  it("clasifica rangos especiales como internos", () => {
    for (const ip of ["0.0.0.0", "100.64.1.1", "172.31.255.255", "192.0.0.8", "198.18.0.1", "203.0.113.9", "240.0.0.1", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::a00:1", "fd12::1", "fe80::1", "no-es-ip"]) {
      expect(isPrivateIp(ip), ip).toBe(true);
    }
    for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "2606:4700:4700::1111"]) expect(isPrivateIp(ip), ip).toBe(false);
  });

  it("el mensaje escapa HTML y quita formato que abriría menciones", () => {
    const msg = buildMessage("Regla", [{ title: "<img src=x onerror=alert(1)> @everyone", slug: "cve-2099-1", ids: ["CVE-2099-1"], severity: "high", priorityBand: "P1", isKev: true, why: "Tu watchlist: x" }], "https://tp.example/", 3);
    expect(msg.html).not.toContain("<img");
    expect(msg.html).toContain("&lt;img");
    expect(msg.text).not.toContain("@everyone");
    expect(msg.text).toContain("https://tp.example/amenaza/cve-2099-1");
    expect(msg.subject).toBe("[ThreatPulse] Regla: 4 amenazas");
    expect(msg.text).toContain("…y 3 más");
  });
});
