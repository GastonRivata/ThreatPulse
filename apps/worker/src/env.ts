import { z } from "zod";

const schema = z.object({
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().default("redis://localhost:6379"),
  NVD_API_KEY: z.string().optional(),
  GITHUB_TOKEN: z.string().optional(),
  /** Clave gratuita de abuse.ch (auth.abuse.ch) para ThreatFox, URLhaus y MalwareBazaar. */
  ABUSECH_AUTH_KEY: z.string().optional(),
  /** URL o email de contacto que va en el User-Agent, como piden NVD y otras fuentes. */
  CONTACT_URL: z.string().default("https://github.com/threatpulse"),
  BACKFILL_DAYS: z.coerce.number().int().min(1).max(120).default(30),
  /** IDs de fuentes separados por coma que no deben correr. */
  SOURCES_DISABLED: z.string().default(""),
  LOG_LEVEL: z.enum(["trace", "debug", "info", "warn", "error"]).default("info"),
  OSV_INCLUDE_MAL: z.string().optional(),
  /** URL pública de la web, para los enlaces de las alertas. */
  SITE_URL: z.preprocess((v) => (typeof v === "string" && v.trim() ? v.trim() : undefined), z.string().url().default("http://localhost:3000")),
});

export type Env = z.infer<typeof schema>;

export function loadEnv(source: Record<string, string | undefined> = process.env): Env {
  const parsed = schema.safeParse(source);
  if (!parsed.success) {
    const msg = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Configuración inválida: ${msg}`);
  }
  // Variables vacías en .env cuentan como no definidas.
  const env = parsed.data;
  if (!env.NVD_API_KEY?.trim()) env.NVD_API_KEY = undefined;
  if (!env.GITHUB_TOKEN?.trim()) env.GITHUB_TOKEN = undefined;
  if (!env.ABUSECH_AUTH_KEY?.trim()) env.ABUSECH_AUTH_KEY = undefined;
  return env;
}

export const VERSION = "0.1.0";
export const userAgent = (env: Env) => `ThreatPulse/${VERSION} (+${env.CONTACT_URL})`;
