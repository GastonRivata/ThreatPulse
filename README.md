# ThreatPulse

Plataforma que agrega, normaliza y prioriza amenazas y vulnerabilidades de ciberseguridad publicadas en la web, indicando siempre **de dónde viene cada dato y qué tan confiable es**.

> Estado: **fase 1 (fundaciones)**. Ingesta real de CISA KEV, CVE.org, NVD, FIRST EPSS, GitHub Advisory Database y OSV, con correlación por identificador, puntajes de confianza y prioridad explicables, un listado mínimo y la página de estado de fuentes. La UI completa llega en la fase 2.

## Arranque rápido

```bash
cp .env.example .env      # completá POSTGRES_PASSWORD y, si tenés, NVD_API_KEY y GITHUB_TOKEN
docker compose up --build
```

- Web: http://localhost:3000
- Estado de fuentes: http://localhost:3000/fuentes

En el primer arranque el worker carga los últimos 30 días (`BACKFILL_DAYS`). CISA KEV y OSV aparecen en uno o dos minutos; CVE.org y NVD tardan más y siguen en segundo plano.

## Estructura

| Carpeta | Contenido |
| --- | --- |
| `apps/web` | Next.js (App Router): UI y API |
| `apps/worker` | Ingesta con BullMQ: una cola por fuente, pipeline de correlación y puntajes |
| `packages/core` | Tipos comunes, CVSS, ecosistemas, reglas de confianza y prioridad, consolidación |
| `packages/connectors` | Conectores (`SourceConnector`: `fetch` → `parse` → `normalize`), cliente HTTP compartido y fixtures reales |
| `packages/db` | Esquema Prisma, migraciones (incluye `tsvector` y `pg_trgm`) y cliente |

## Desarrollo sin Docker

Requiere Node 22, pnpm 10, PostgreSQL 17 y Redis.

```bash
pnpm install
export DATABASE_URL=postgresql://threatpulse:threatpulse@localhost:5432/threatpulse
pnpm db:migrate
pnpm build
pnpm --filter @threatpulse/worker run-source cisa-kev osv   # corre fuentes una vez, sin Redis
pnpm --filter @threatpulse/web dev
```

## Tests

```bash
pnpm test                                   # unitarios (parsers con fixtures reales, scoring, filtros, exportaciones)
TEST_DATABASE_URL=postgresql://…/threatpulse_test pnpm test             # + integración del pipeline con Postgres
TEST_DATABASE_URL=postgresql://…/threatpulse_test pnpm --filter @threatpulse/web test:e2e   # Playwright (Chrome)
```

Los tests de integración y e2e **borran** la base de `TEST_DATABASE_URL` (su nombre tiene que incluir "test").
Los e2e cargan datos de prueba, compilan la web en modo producción (para probar la CSP real) y recorren
el criterio "Python + PyPI + explotada + CVSS ≥ 7". Con `E2E_DEV=1` usan el servidor de desarrollo, y con
`PW_CHANNEL=chromium` el Chromium de Playwright en lugar de Chrome.

## Búsqueda y filtros

Todos los filtros viven en la URL, así que cualquier búsqueda se puede compartir. Ejemplos:

- `/?lang=python&eco=PyPI&exploit=yes&cvssMin=7`: Python en PyPI, explotadas (KEV o exploit público) y CVSS ≥ 7.
- `/?pkg=django&version=4.2.0`: amenazas que afectan a esa versión exacta del paquete.
- `/?kev=yes&sort=epss`: explotadas según CISA, ordenadas por probabilidad de explotación.
- `/?owasp=A03&pubFrom=2026-01-01`: inyecciones publicadas desde enero.

La lista completa de parámetros está en `packages/core/src/filters.ts`. Los parámetros inválidos se ignoran y se avisan.

Cada ficha (`/amenaza/<id>`) se puede exportar en JSON, Markdown, CSV y STIX 2.1 (`/amenaza/<id>/exportar?formato=stix`).
Los IoCs se muestran desactivados (`hxxp://ejemplo[.]com`); van sin desactivar solo en JSON y STIX, que son formatos para herramientas.

## Agregar una fuente

1. Crear `packages/connectors/src/connectors/<fuente>.ts` que exporte un `SourceConnector` con sus metadatos (`tier`, `publisher`, `every`, `rateLimit`).
2. Guardar respuestas reales en `packages/connectors/test/fixtures/` y escribir el test del parser.
3. Sumarlo al registro en `packages/connectors/src/registry.ts`. El worker lo programa solo.

## Atribución

This product uses the NVD API but is not endorsed or certified by the NVD. EPSS es de FIRST.org. Los datos de CISA KEV, CVE.org, GitHub Advisory Database y OSV.dev pertenecen a sus respectivos publicadores y se usan según sus términos.
