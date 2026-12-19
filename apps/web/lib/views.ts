import { parseFilters, serializeFilters } from "@threatpulse/core";

/**
 * Convierte un enlace del listado ("/?eco=npm", "https://…/?eco=npm") o una query string ("eco=npm")
 * en filtros canónicos, sin página ni orden.
 */
export function canonicalQuery(input: string): string {
  const raw = input.trim();
  if (!raw) return "";
  let qs = raw;
  if (/^(https?:\/\/|\/)/i.test(raw) || raw.includes("?")) {
    try {
      qs = new URL(raw, "http://x").search;
    } catch {
      /* se usa tal cual */
    }
  }
  const { filters } = parseFilters(new URLSearchParams(qs.replace(/^[^?]*\?/, "").replace(/^\?/, "")));
  const { page: _p, sort: _s, ...rest } = filters;
  return serializeFilters(rest);
}
