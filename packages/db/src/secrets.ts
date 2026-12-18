import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

/**
 * Cifrado de la configuración de los canales de alerta (tokens de bots, URLs de webhooks).
 * AES-256-GCM con una clave derivada de AUTH_SECRET (HKDF), así no hay un secreto más que manejar.
 * Formato: v1.<iv>.<tag>.<datos>, en base64url.
 */
function keyFrom(secret: string | undefined): Buffer {
  if (!secret || secret.length < 32) throw new Error("AUTH_SECRET falta o es demasiado corto (mínimo 32 caracteres)");
  return Buffer.from(hkdfSync("sha256", secret, "threatpulse", "alert-channel-config", 32));
}

export function encryptJson(value: unknown, secret = process.env.AUTH_SECRET): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", keyFrom(secret), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  return ["v1", iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), data.toString("base64url")].join(".");
}

export function decryptJson<T = unknown>(payload: string, secret = process.env.AUTH_SECRET): T {
  const [v, iv, tag, data] = payload.split(".");
  if (v !== "v1" || !iv || !tag || !data) throw new Error("Configuración cifrada inválida");
  const decipher = createDecipheriv("aes-256-gcm", keyFrom(secret), Buffer.from(iv, "base64url"));
  decipher.setAuthTag(Buffer.from(tag, "base64url"));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(data, "base64url")), decipher.final()]).toString("utf8")) as T;
}
