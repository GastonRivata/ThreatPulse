/**
 * Convierte texto libre en una consulta tsquery con prefijos: "log4j rce" → "log4j:* & rce:*".
 * Solo deja letras, números, punto, guion y guion bajo: el resto se descarta.
 */
export function toPrefixTsQuery(q: string): string | null {
  const terms = q
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.replace(/[^\p{L}\p{N}._-]/gu, ""))
    .filter((t) => t.length > 0)
    .slice(0, 8);
  return terms.length ? terms.map((t) => `${t}:*`).join(" & ") : null;
}
