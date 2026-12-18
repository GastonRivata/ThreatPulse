import type { IocType } from "./types.js";

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
const HEX = { md5: 32, sha1: 40, sha256: 64 } as const;

/**
 * Valida y normaliza un IoC. Devuelve null si no tiene un formato válido.
 * Acepta valores desactivados (hxxp, [.]) y los guarda en su forma real:
 * se desactivan solo al mostrarlos.
 */
export function normalizeIoc(type: IocType, raw: string): string | null {
  let v = raw.trim().replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[@\]/g, "@").replace(/^hxxp/i, "http").replace(/^fxp/i, "ftp");
  if (!v || v.length > 2048) return null;
  switch (type) {
    case "ipv4": {
      v = v.replace(/:\d+$/, "");
      return IPV4.test(v) ? v : null;
    }
    case "ipv6":
      return /^[0-9a-f:]+$/i.test(v) && v.includes(":") && v.length <= 45 ? v.toLowerCase() : null;
    case "domain": {
      v = v.toLowerCase().replace(/\.$/, "");
      return DOMAIN.test(v) ? v : null;
    }
    case "url":
      try {
        const u = new URL(v);
        return ["http:", "https:", "ftp:"].includes(u.protocol) ? u.toString() : null;
      } catch {
        return null;
      }
    case "email":
      return /^[^\s@]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$/i.test(v) ? v.toLowerCase() : null;
    case "md5":
    case "sha1":
    case "sha256": {
      v = v.toLowerCase();
      return new RegExp(`^[0-9a-f]{${HEX[type]}}$`).test(v) ? v : null;
    }
  }
}

/** Tipo de IoC según su forma, para fuentes que no lo informan. */
export function guessIocType(raw: string): IocType | null {
  const v = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(v)) return "sha256";
  if (/^[0-9a-f]{40}$/i.test(v)) return "sha1";
  if (/^[0-9a-f]{32}$/i.test(v)) return "md5";
  if (/^(hxxps?|https?|ftp):\/\//i.test(v)) return "url";
  if (normalizeIoc("ipv4", v)) return "ipv4";
  if (v.includes("@")) return "email";
  if (normalizeIoc("domain", v)) return "domain";
  return null;
}
