import { createHmac } from "node:crypto";
import { lookup } from "node:dns/promises";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import nodemailer from "nodemailer";
import { z } from "zod";

/**
 * Canales de alerta: validación de la configuración, armado del mensaje y envío.
 * Reglas de seguridad: solo HTTPS, sin seguir redirecciones, timeout de 10 s, nada de IPs privadas
 * en webhooks (evita SSRF hacia la red interna), y textos de terceros siempre como texto plano.
 */

export const CHANNEL_KINDS = ["email", "telegram", "slack", "discord", "webhook"] as const;
export type ChannelKind = (typeof CHANNEL_KINDS)[number];

const https = (hosts?: RegExp) =>
  z.string().trim().max(500).url().refine((u) => {
    const url = new URL(u);
    return url.protocol === "https:" && !url.username && !url.password && (!hosts || hosts.test(url.hostname));
  }, "URL inválida");

export const channelConfigSchemas = {
  email: z.object({ to: z.string().trim().toLowerCase().email().max(200) }),
  telegram: z.object({ botToken: z.string().trim().regex(/^\d{5,15}:[\w-]{30,60}$/, "token inválido"), chatId: z.string().trim().regex(/^-?\d{1,20}$|^@[\w]{5,40}$/, "chat inválido") }),
  slack: z.object({ url: https(/^hooks\.slack\.com$/) }),
  discord: z.object({ url: https(/^(discord|discordapp)\.com$/).refine((u) => new URL(u).pathname.startsWith("/api/webhooks/"), "URL inválida") }),
  webhook: z.object({ url: https(), secret: z.string().max(200).optional() }),
} satisfies Record<ChannelKind, z.ZodType>;

export type ChannelConfig<K extends ChannelKind = ChannelKind> = z.infer<(typeof channelConfigSchemas)[K]>;

/** Texto visible del canal, sin secretos. */
export function channelLabel(kind: ChannelKind, cfg: ChannelConfig): string {
  switch (kind) {
    case "email": {
      const [u, d] = (cfg as ChannelConfig<"email">).to.split("@");
      return `${u!.slice(0, 2)}…@${d}`;
    }
    case "telegram": return `chat ${(cfg as ChannelConfig<"telegram">).chatId}`;
    default: return new URL((cfg as { url: string }).url).hostname;
  }
}

export interface AlertItem {
  title: string;
  slug: string;
  ids: string[];
  severity: string;
  priorityBand: string;
  isKev: boolean;
  /** Por qué llegó: "nueva", "agregada a KEV", "tu watchlist: lodash 4.17.20 (corregida en 4.17.21)". */
  why: string;
}

export interface AlertMessage {
  subject: string;
  text: string;
  html: string;
  json: unknown;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
/** Telegram, Slack y Discord interpretan formato: se quita lo que podría abrir enlaces o menciones. */
const plain = (s: string) => s.replace(/[<>@*_`~|[\]]/g, " ").replace(/\s+/g, " ").trim();

export const MAX_ITEMS_PER_MESSAGE = 25;

export function buildMessage(ruleName: string, items: AlertItem[], siteUrl: string, extra = 0): AlertMessage {
  const base = siteUrl.replace(/\/$/, "");
  const subject = `[ThreatPulse] ${ruleName}: ${items.length + extra} ${items.length + extra === 1 ? "amenaza" : "amenazas"}`;
  const lines = items.map((i) => `- ${i.priorityBand} ${i.isKev ? "[KEV] " : ""}${plain(i.title)} (${i.ids.slice(0, 2).join(", ") || i.slug})\n  ${plain(i.why)}\n  ${base}/amenaza/${i.slug}`);
  const more = extra ? `\n…y ${extra} más en ${base}/mis/alertas` : "";
  const text = `${subject}\n\n${lines.join("\n\n")}${more}\n\nRevisá cada ficha antes de actuar: los datos vienen de fuentes externas.\n`;
  const html = `<p>${esc(subject)}</p><ul>${items
    .map((i) => `<li><strong>${esc(i.priorityBand)}</strong> ${i.isKev ? "<strong>[KEV]</strong> " : ""}<a href="${esc(`${base}/amenaza/${encodeURIComponent(i.slug)}`)}">${esc(i.title)}</a> (${esc(i.ids.slice(0, 2).join(", "))})<br>${esc(i.why)}</li>`)
    .join("")}</ul>${extra ? `<p>…y ${extra} más.</p>` : ""}<p>Revisá cada ficha antes de actuar: los datos vienen de fuentes externas.</p>`;
  const json = { rule: ruleName, total: items.length + extra, items: items.map((i) => ({ ...i, url: `${base}/amenaza/${i.slug}` })) };
  return { subject, text, html, json };
}

// ---------- SSRF ----------

// Rangos que no son Internet pública: privados, loopback, link-local (metadata de nubes), CGNAT,
// documentación, benchmarking, multicast/reservados y sus equivalentes IPv6 (incluye NAT64 y 6to4).
// BlockList ya compara las IPv6 mapeadas (::ffff:a.b.c.d o ::ffff:7f00:1) contra las reglas IPv4.
const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
] as const) blocked.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [
  ["::", 127], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32],
  ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
] as const) blocked.addSubnet(net, prefix, "ipv6");

export function isPrivateIp(ip: string): boolean {
  const v = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (mapped) return isPrivateIp(mapped[1]!);
  const family = isIP(v);
  if (family === 4) return blocked.check(v, "ipv4");
  if (family === 6) return blocked.check(v, "ipv6");
  return true; // lo que no es una IP válida no se usa como destino
}

const allowPrivateDefault = () => process.env.ALERTS_ALLOW_PRIVATE_WEBHOOKS === "1";

/** Rechaza destinos que resuelven a direcciones internas (salvo que se permita para pruebas locales). */
export async function assertPublicHost(url: string, allowPrivate = allowPrivateDefault()): Promise<void> {
  if (allowPrivate) return;
  const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
  const addrs = isIP(host) ? [{ address: host }] : await lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) throw new Error(`El destino ${host} resuelve a una dirección interna`);
}

/**
 * Resolución DNS que vuelve a validar las direcciones en el momento de conectar. Sin esto, un dominio
 * podría resolver a una IP pública en el chequeo y a una interna al conectar (DNS rebinding).
 */
function guardedLookup(allowPrivate: boolean): LookupFunction {
  return (hostname, options, callback) => {
    dnsLookup(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err, "", 0);
      const list = addresses as unknown as LookupAddress[];
      if (!allowPrivate && (!list.length || list.some((a) => isPrivateIp(a.address)))) {
        return callback(Object.assign(new Error(`El destino ${hostname} resuelve a una dirección interna`), { code: "EPRIVATE" }), "", 0);
      }
      if ((options as { all?: boolean }).all) return (callback as unknown as (e: null, a: LookupAddress[]) => void)(null, list);
      callback(null, list[0]!.address, list[0]!.family);
    });
  };
}

/** POST sin seguir redirecciones, con timeout de 10 s y la IP validada al conectar. */
async function post(url: string, body: string, headers: Record<string, string>): Promise<void> {
  const allowPrivate = allowPrivateDefault();
  await assertPublicHost(url, allowPrivate);
  const u = new URL(url);
  if (u.protocol !== "https:" && !(allowPrivate && u.protocol === "http:")) throw new Error("Solo se permiten destinos HTTPS");
  const request = u.protocol === "https:" ? httpsRequest : httpRequest;
  const status = await new Promise<number>((resolve, reject) => {
    const req = request(
      u,
      {
        method: "POST",
        headers: { "user-agent": "ThreatPulse-alerts", "content-length": Buffer.byteLength(body), ...headers },
        lookup: guardedLookup(allowPrivate),
        timeout: 10_000,
      },
      (res) => {
        res.resume(); // la respuesta no se usa
        resolve(res.statusCode ?? 0);
      },
    );
    req.on("timeout", () => req.destroy(new Error("Tiempo de espera agotado")));
    req.on("error", reject);
    req.end(body);
  });
  if (status < 200 || status >= 300) throw Object.assign(new Error(`HTTP ${status}`), { status });
}

let transport: nodemailer.Transporter | null = null;

export async function sendToChannel(kind: ChannelKind, cfg: ChannelConfig, msg: AlertMessage): Promise<void> {
  switch (kind) {
    case "email": {
      const smtp = process.env.SMTP_URL;
      if (!smtp) throw new Error("Falta SMTP_URL para enviar emails");
      transport ??= nodemailer.createTransport(smtp);
      await transport.sendMail({ from: process.env.MAIL_FROM ?? "ThreatPulse <alertas@threatpulse.local>", to: (cfg as ChannelConfig<"email">).to, subject: msg.subject, text: msg.text, html: msg.html });
      return;
    }
    case "telegram": {
      const c = cfg as ChannelConfig<"telegram">;
      await post(`https://api.telegram.org/bot${c.botToken}/sendMessage`, JSON.stringify({ chat_id: c.chatId, text: msg.text.slice(0, 4000), disable_web_page_preview: true }), { "content-type": "application/json" });
      return;
    }
    case "slack":
      await post((cfg as ChannelConfig<"slack">).url, JSON.stringify({ text: msg.text.slice(0, 3900) }), { "content-type": "application/json" });
      return;
    case "discord":
      // allowed_mentions vacío: un título con @everyone no notifica a nadie.
      await post((cfg as ChannelConfig<"discord">).url, JSON.stringify({ content: msg.text.slice(0, 1990), allowed_mentions: { parse: [] } }), { "content-type": "application/json" });
      return;
    case "webhook": {
      const c = cfg as ChannelConfig<"webhook">;
      const body = JSON.stringify(msg.json);
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (c.secret) headers["x-threatpulse-signature"] = `sha256=${createHmac("sha256", c.secret).update(body).digest("hex")}`;
      await post(c.url, body, headers);
      return;
    }
  }
}
