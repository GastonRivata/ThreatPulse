import { createHmac } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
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

function isPrivateIp(ip: string): boolean {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number) as [number, number];
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  if (v.startsWith("::ffff:")) return isPrivateIp(v.slice(7));
  return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80") || v.startsWith("ff");
}

/** Rechaza destinos que resuelven a direcciones internas (salvo que se permita para pruebas locales). */
export async function assertPublicHost(url: string, allowPrivate = process.env.ALERTS_ALLOW_PRIVATE_WEBHOOKS === "1"): Promise<void> {
  if (allowPrivate) return;
  const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
  const addrs = isIP(host) ? [{ address: host }] : await lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) throw new Error(`El destino ${host} resuelve a una dirección interna`);
}

async function post(url: string, body: string, headers: Record<string, string>): Promise<void> {
  await assertPublicHost(url);
  const res = await fetch(url, { method: "POST", body, headers: { "user-agent": "ThreatPulse-alerts", ...headers }, redirect: "manual", signal: AbortSignal.timeout(10_000) });
  if (res.status < 200 || res.status >= 300) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
  await res.body?.cancel();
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
