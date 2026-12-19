import { ATTACK_VECTORS, PRIORITY_BANDS, SEVERITY_FILTERS, SORTS, SOURCE_TIERS, THREAT_TYPES } from "@threatpulse/core";
import { API_DEFAULT_LIMIT, API_MAX_LIMIT, API_RATE_LIMIT } from "@/lib/api-config";

type Param = { name: string; description: string; schema: Record<string, unknown>; example?: string | number };

const csv = (values?: readonly string[]) => (values ? { type: "string", description: `Uno o más, separados por coma: ${values.join(", ")}` } : { type: "string" });
const yesNo = { type: "string", enum: ["yes", "no"] };

/** Los mismos filtros que el listado de la web (y que las URLs compartibles). */
export const FILTER_PARAMS: Param[] = [
  { name: "q", description: "Búsqueda de texto (título, descripción, identificadores).", schema: { type: "string", maxLength: 200 }, example: "log4j" },
  { name: "lang", description: "Lenguajes (python, javascript, java, go…).", schema: csv() },
  { name: "eco", description: "Ecosistemas de paquetes (PyPI, npm, Maven, Go…).", schema: csv(), example: "PyPI" },
  { name: "pkg", description: "Nombre de paquete.", schema: { type: "string" } },
  { name: "version", description: "Con `pkg`: solo amenazas que afectan esa versión.", schema: { type: "string" } },
  { name: "vendor", description: "Fabricante.", schema: { type: "string" } },
  { name: "product", description: "Producto.", schema: { type: "string" } },
  { name: "platform", description: "Plataformas.", schema: csv() },
  { name: "type", description: "Tipo de amenaza.", schema: csv(THREAT_TYPES) },
  { name: "sev", description: "Severidad.", schema: csv(SEVERITY_FILTERS), example: "critical,high" },
  { name: "cvssMin", description: "CVSS mínimo (0-10).", schema: { type: "number", minimum: 0, maximum: 10 }, example: 7 },
  { name: "cvssMax", description: "CVSS máximo (0-10).", schema: { type: "number", minimum: 0, maximum: 10 } },
  { name: "epssMin", description: "EPSS mínimo, en porcentaje (0-100).", schema: { type: "number", minimum: 0, maximum: 100 } },
  { name: "epssMax", description: "EPSS máximo, en porcentaje (0-100).", schema: { type: "number", minimum: 0, maximum: 100 } },
  { name: "prio", description: "Banda de prioridad.", schema: csv(PRIORITY_BANDS) },
  { name: "kev", description: "En el catálogo CISA KEV (explotada activamente).", schema: yesNo, example: "yes" },
  { name: "exploit", description: "Con exploit público.", schema: yesNo },
  { name: "patch", description: "Con corrección publicada.", schema: yesNo },
  { name: "cwe", description: "CWE (por ejemplo CWE-79).", schema: csv() },
  { name: "owasp", description: "Categorías OWASP Top 10 (A01…A10).", schema: csv() },
  { name: "av", description: "Vector de ataque.", schema: csv(ATTACK_VECTORS) },
  { name: "auth", description: "`none`: no requiere privilegios.", schema: { type: "string", enum: ["none", "required"] } },
  { name: "ui", description: "`none`: no requiere interacción del usuario.", schema: { type: "string", enum: ["none", "required"] } },
  { name: "attack", description: "Técnicas MITRE ATT&CK (T1190…).", schema: csv() },
  { name: "actor", description: "Actor de amenaza.", schema: { type: "string" } },
  { name: "family", description: "Familia de malware.", schema: { type: "string" } },
  { name: "sector", description: "Sectores.", schema: csv() },
  { name: "region", description: "Regiones.", schema: csv() },
  { name: "source", description: "IDs de fuentes (ver /api/v1/fuentes).", schema: csv() },
  { name: "tier", description: "Nivel de confianza de la fuente.", schema: csv(SOURCE_TIERS) },
  { name: "confMin", description: "Confianza mínima (0-100).", schema: { type: "integer", minimum: 0, maximum: 100 } },
  { name: "pubFrom", description: "Publicada desde (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "pubTo", description: "Publicada hasta (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "updFrom", description: "Actualizada desde (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "updTo", description: "Actualizada hasta (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "seenFrom", description: "Vista por primera vez desde (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "seenTo", description: "Vista por primera vez hasta (AAAA-MM-DD).", schema: { type: "string", format: "date" } },
  { name: "rejected", description: "Incluir CVEs rechazados (`yes`) o solo esos.", schema: yesNo },
  { name: "sort", description: "Orden.", schema: { type: "string", enum: [...SORTS], default: "priority" } },
];

const PAGING_PARAMS: Param[] = [
  { name: "limit", description: `Resultados por página (1-${API_MAX_LIMIT}).`, schema: { type: "integer", minimum: 1, maximum: API_MAX_LIMIT, default: API_DEFAULT_LIMIT } },
  { name: "cursor", description: "El `next_cursor` de la página anterior. Mantené los demás parámetros iguales.", schema: { type: "string" } },
  { name: "updated_since", description: "Solo amenazas actualizadas después de esta fecha (ISO 8601). Útil para sincronizar con `sort=updated`.", schema: { type: "string", format: "date-time" }, example: "2026-12-01T00:00:00Z" },
];

const toParam = (p: Param) => ({ name: p.name, in: "query", required: false, description: p.description, schema: p.schema, ...(p.example !== undefined ? { example: p.example } : {}) });

const rateHeaders = {
  "X-RateLimit-Limit": { description: "Pedidos permitidos por minuto.", schema: { type: "integer" } },
  "X-RateLimit-Remaining": { description: "Pedidos que quedan en la ventana actual.", schema: { type: "integer" } },
  "X-RateLimit-Reset": { description: "Segundos hasta que se reinicia la ventana.", schema: { type: "integer" } },
};
const errorResponse = (description: string) => ({ description, content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } });
const tooMany = {
  description: `Más de ${API_RATE_LIMIT} pedidos por minuto desde la misma IP.`,
  headers: { "Retry-After": { description: "Segundos a esperar.", schema: { type: "integer" } } },
  content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } },
};

export function openApiSpec(site: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "ThreatPulse API",
      version: "1.0.0",
      description:
        `API pública de solo lectura de ThreatPulse. No requiere autenticación; el límite es de ${API_RATE_LIMIT} pedidos por minuto por IP. ` +
        "Los datos vienen de fuentes externas (NVD, CISA KEV, FIRST EPSS, GitHub Advisory Database, OSV.dev y otras): revisá la atribución y los términos de cada una. " +
        "This product uses the NVD API but is not endorsed or certified by the NVD.",
    },
    servers: [{ url: `${site}/api/v1` }],
    // Pública: sin autenticación.
    security: [],
    paths: {
      "/amenazas": {
        get: {
          operationId: "listThreats",
          summary: "Listar amenazas",
          description: "Mismos filtros y orden que el listado de la web. Paginación por cursor: seguí `pagination.next_cursor` (o `next_url`) hasta que `has_more` sea false.",
          parameters: [...FILTER_PARAMS, ...PAGING_PARAMS].map(toParam),
          responses: {
            "200": {
              description: "Una página de amenazas.",
              headers: rateHeaders,
              content: { "application/json": { schema: { $ref: "#/components/schemas/ThreatPage" } } },
            },
            "400": errorResponse("Parámetros inválidos o desconocidos (se listan en `error.details`)."),
            "429": tooMany,
          },
        },
      },
      "/amenazas/{id}": {
        get: {
          operationId: "getThreat",
          summary: "Ficha de una amenaza",
          parameters: [{ name: "id", in: "path", required: true, description: "El `id` del listado (por ejemplo `cve-2021-44228`).", schema: { type: "string" } }],
          responses: {
            "200": { description: "Ficha completa.", headers: rateHeaders, content: { "application/json": { schema: { type: "object", properties: { data: { $ref: "#/components/schemas/ThreatDetail" } } } } } },
            "301": { description: "La amenaza se unificó con otra: `Location` apunta a la vigente." },
            "404": errorResponse("No existe."),
            "429": tooMany,
          },
        },
      },
      "/fuentes": {
        get: {
          operationId: "listSources",
          summary: "Fuentes y su estado",
          responses: {
            "200": { description: "Fuentes configuradas.", headers: rateHeaders, content: { "application/json": { schema: { type: "object", properties: { data: { type: "array", items: { $ref: "#/components/schemas/Source" } } } } } } },
            "429": tooMany,
          },
        },
      },
    },
    components: {
      schemas: {
        Error: {
          type: "object",
          required: ["error"],
          properties: { error: { type: "object", required: ["code", "message"], properties: { code: { type: "string" }, message: { type: "string" }, details: {} } } },
        },
        AiSummary: {
          type: ["object", "null"],
          description: "Resumen en español generado con IA a partir de los datos de las fuentes. Puede tener errores.",
          properties: { text: { type: "string" }, model: { type: "string" }, generated_at: { type: "string", format: "date-time" }, note: { type: "string" } },
        },
        ThreatSummary: {
          type: "object",
          properties: {
            id: { type: "string", example: "cve-2021-44228" },
            url: { type: "string", format: "uri" },
            api_url: { type: "string", format: "uri" },
            identifiers: { type: "array", items: { type: "string" }, example: ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"] },
            type: { type: "string", enum: [...THREAT_TYPES] },
            title: { type: "string" },
            severity: { type: "string", enum: ["critical", "high", "medium", "low", "none", "unknown"] },
            cvss: { type: ["object", "null"], properties: { version: { type: "string" }, score: { type: "number" } } },
            epss: { type: ["object", "null"], properties: { score: { type: "number" }, percentile: { type: "number" } } },
            kev: { type: "boolean", description: "Está en CISA KEV (explotada activamente)." },
            ransomware: { type: "boolean" },
            public_exploit: { type: "boolean" },
            patch_available: { type: "boolean" },
            rejected: { type: "boolean" },
            priority: { type: "object", properties: { band: { type: "string", enum: [...PRIORITY_BANDS] }, score: { type: "integer" } } },
            confidence: { type: "object", properties: { label: { type: "string" }, score: { type: "integer" } } },
            affected: { type: "array", items: { type: "object" }, description: "Hasta 3 productos o paquetes; la ficha tiene la lista completa." },
            sources: { type: "array", items: { type: "string" } },
            published_at: { type: ["string", "null"], format: "date-time" },
            updated_at: { type: "string", format: "date-time" },
            ai_summary: { $ref: "#/components/schemas/AiSummary" },
          },
        },
        ThreatPage: {
          type: "object",
          properties: {
            data: { type: "array", items: { $ref: "#/components/schemas/ThreatSummary" } },
            pagination: {
              type: "object",
              properties: {
                limit: { type: "integer" },
                next_cursor: { type: ["string", "null"] },
                has_more: { type: "boolean" },
                next_url: { type: ["string", "null"], format: "uri" },
              },
            },
          },
        },
        ThreatDetail: {
          type: "object",
          description:
            "Ficha completa: identificadores, puntajes con su explicación, productos afectados con rangos de versiones, " +
            "remediaciones (`origin`: source, template o ai), referencias, IoCs (`value_defanged` para mostrar, `value` sin tocar para herramientas) y fuentes.",
          properties: {
            id: { type: "string" },
            description: { type: ["string", "null"] },
            affected: { type: "array", items: { type: "object" } },
            remediations: { type: "array", items: { type: "object", properties: { kind: { type: "string" }, text: { type: "string" }, origin: { type: "string", enum: ["source", "template", "ai"] } } } },
            iocs: { type: "array", items: { type: "object", properties: { type: { type: "string" }, value_defanged: { type: "string" }, value: { type: "string" } } } },
            ai_summary: { $ref: "#/components/schemas/AiSummary" },
          },
        },
        Source: {
          type: "object",
          properties: {
            id: { type: "string" }, name: { type: "string" }, homepage: { type: "string" }, terms_url: { type: ["string", "null"] },
            kind: { type: "string" }, tier: { type: "string", enum: [...SOURCE_TIERS] },
            status: { type: "string", enum: ["ok", "failing", "waiting", "disabled"] },
            last_success_at: { type: ["string", "null"], format: "date-time" }, reports: { type: "integer" },
          },
        },
      },
    },
  };
}
