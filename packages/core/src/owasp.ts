import data from "./data/owasp-2021.json" with { type: "json" };

/** Mapeo oficial CWE → OWASP Top 10 2021 (sacado de las páginas de cada categoría en el repo de OWASP). */
export const OWASP_2021_CATEGORIES = data.categories as Record<string, string>;
const CATEGORIES_EN = data.categoriesEn as Record<string, string>;

/** Nombre de la categoría OWASP en el idioma pedido (es por defecto). */
export function owaspCategoryName(id: string, locale = "es"): string {
  return (locale === "en" ? CATEGORIES_EN[id] : OWASP_2021_CATEGORIES[id]) ?? id;
}
const CWE_TO_OWASP = data.cweToCategory as Record<string, string>;
const CWE_NAMES = data.cweNames as Record<string, string>;

export function owaspForCwe(cwe: string): string | undefined {
  return CWE_TO_OWASP[cwe];
}

export function cweName(cwe: string): string | undefined {
  return CWE_NAMES[cwe];
}

export function cwesForOwasp(category: string): string[] {
  return Object.entries(CWE_TO_OWASP)
    .filter(([, c]) => c === category)
    .map(([cwe]) => cwe);
}

export function allMappedCwes(): { id: string; name?: string; owasp: string }[] {
  return Object.entries(CWE_TO_OWASP).map(([id, owasp]) => ({ id, name: CWE_NAMES[id], owasp }));
}
