import { randomBytes, scrypt as scryptCb, timingSafeEqual, type ScryptOptions } from "node:crypto";

/**
 * Contraseñas con scrypt (incluido en Node, sin dependencias nativas).
 * Formato: scrypt:N:r:p:<sal base64url>:<hash base64url> (sin "$", que .env interpretaría como variable). Se genera con `pnpm --filter @threatpulse/web hash-password`.
 */
const scrypt = (pw: string, salt: Buffer, len: number, opts: ScryptOptions) =>
  new Promise<Buffer>((resolve, reject) => scryptCb(pw, salt, len, opts, (err, key) => (err ? reject(err) : resolve(key))));

const PARAMS = { N: 2 ** 15, r: 8, p: 1 };

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, 32, { ...PARAMS, maxmem: 64 * 1024 * 1024 });
  return ["scrypt", PARAMS.N, PARAMS.r, PARAMS.p, salt.toString("base64url"), key.toString("base64url")].join(":");
}

export async function verifyPassword(password: string, stored: string | undefined): Promise<boolean> {
  const parts = (stored ?? "").trim().split(":");
  // Sin hash configurado igual se calcula uno, para que el tiempo de respuesta no lo delate.
  const valid = parts.length === 6 && parts[0] === "scrypt";
  const [N, r, p] = valid ? parts.slice(1, 4).map(Number) : [PARAMS.N, PARAMS.r, PARAMS.p];
  const salt = valid ? Buffer.from(parts[4]!, "base64url") : randomBytes(16);
  const expected = valid ? Buffer.from(parts[5]!, "base64url") : randomBytes(32);
  if (!N || !r || !p || N > 2 ** 20) return false;
  const key = await scrypt(password, salt, expected.length, { N, r, p, maxmem: 256 * 1024 * 1024 });
  return valid && key.length === expected.length && timingSafeEqual(key, expected);
}
