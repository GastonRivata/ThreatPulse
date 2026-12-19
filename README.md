# ThreatPulse

Plataforma que agrega, normaliza y prioriza amenazas y vulnerabilidades de ciberseguridad publicadas en la web, indicando siempre **de dónde viene cada dato y qué tan confiable es**.

> Estado: **fase 7 (endurecimiento y publicación)**. Agrega bases oficiales (CISA KEV, CVE.org, NVD, EPSS, GitHub Advisory Database, OSV), avisos de fabricantes y CERTs, blogs de investigación, abuse.ch, SANS ISC, Exploit-DB (solo metadatos), medios y señales tempranas; los correlaciona, explica la confianza y la prioridad, y ofrece panel en vivo, watchlists con alertas, API pública, feeds y resúmenes opcionales con IA.

**Publicar gratis** (Vercel + Neon + GitHub Actions): ver [docs/despliegue.md](docs/despliegue.md).

## Arranque rápido

```bash
cp .env.example .env      # completá POSTGRES_PASSWORD y, si tenés, NVD_API_KEY, GITHUB_TOKEN y ABUSECH_AUTH_KEY
docker compose up --build
```

- Web: http://localhost:3000
- Panel: http://localhost:3000/panel
- Estado de fuentes: http://localhost:3000/fuentes

En el primer arranque el worker carga los últimos 30 días (`BACKFILL_DAYS`). CISA KEV y OSV aparecen en uno o dos minutos; CVE.org y NVD tardan más y siguen en segundo plano.

## Arquitectura

```
                 ┌──────────────── fuentes públicas (APIs, CSAF, RSS) ────────────────┐
                 ▼                                                                     │
  worker ── fetch → parse (zod) → normalize → correlación/dedup → puntajes → alertas → IA (opcional)
     │                                     │
     └──────────── escribe ───────────► PostgreSQL ◄─── lee ─── web (Next.js): UI, API /api/v1, feeds, SSE
```

- **Worker**: dos modos. `main.ts` corre siempre, con BullMQ/Redis y una cola por fuente (Docker o una VM).
  `once.ts` hace una pasada y termina (cron de GitHub Actions); corre solo las fuentes vencidas según su intervalo.
- **Conectores** (`packages/connectors`): cada fuente implementa `SourceConnector` y comparte un cliente HTTP con
  User-Agent, `robots.txt`, ETag/If-Modified-Since, backoff y límites de tamaño. Una fuente caída no frena a las demás.
- **Núcleo** (`packages/core`): normalización, CVSS, ecosistemas, consolidación de reportes y las reglas
  explicables de confianza y prioridad.
- **Web**: renderiza en el servidor con una CSP estricta por nonce. Los eventos en vivo llegan por SSE o, en serverless,
  por consulta periódica.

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
`PW_CHANNEL=chromium` el Chromium de Playwright en lugar de Chrome (o `PW_EXECUTABLE=/ruta/a/chrome` para uno ya
instalado). El criterio de alertas (`e2e/usuarios.spec.ts`) necesita Mailpit (`docker compose up -d mailpit`);
si no está corriendo, ese test se saltea.

### CI

`.github/workflows/ci.yml` corre en cada PR y en `main`: tipos, tests unitarios (con cobertura mínima de parsers y
núcleo), integración contra Postgres y Playwright contra el build de producción, con Mailpit. También prueba el
tiempo real en modo consulta, como corre en Vercel.

## Seguridad

- **XSS**: todo texto externo se guarda como texto plano y React lo escapa; nada se inserta como HTML.
  CSP con nonce por pedido y `strict-dynamic`, sin `unsafe-inline` ni `unsafe-eval` en producción; la API y los
  feeds llevan `default-src 'none'`. Además HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **IoCs desactivados**: URLs, dominios e IPs se muestran como `hxxp://ejemplo[.]com` y nunca como enlaces, también en
  exportaciones, feeds, alertas y resúmenes de IA.
- **SSRF**: los webhooks de alertas solo aceptan HTTPS, no siguen redirecciones, tienen timeout y rechazan destinos
  privados, de loopback, link-local (metadata de nubes), CGNAT y reservados, también si el DNS cambia entre el chequeo
  y la conexión (la IP se valida al conectar). Los conectores solo piden URLs fijas en el código.
- **Límites**: API y feeds 60 pedidos por minuto por IP más un tope global; login 5 intentos fallidos cada 15 minutos
  por IP. En Docker se cuentan en memoria; en Vercel, en Postgres (compartido entre instancias).
- **Secretos** solo en variables de entorno; los de canales de alerta se guardan cifrados (AES-256-GCM).
- **Exploits y malware**: de Exploit-DB y de los repositorios PoC solo se guardan metadatos y enlace; nunca se descarga
  ni se sirve código de exploits ni muestras.

## Búsqueda y filtros

Todos los filtros viven en la URL, así que cualquier búsqueda se puede compartir. Ejemplos:

- `/?lang=python&eco=PyPI&exploit=yes&cvssMin=7`: Python en PyPI, explotadas (KEV o exploit público) y CVSS ≥ 7.
- `/?pkg=django&version=4.2.0`: amenazas que afectan a esa versión exacta del paquete.
- `/?kev=yes&sort=epss`: explotadas según CISA, ordenadas por probabilidad de explotación.
- `/?owasp=A03&pubFrom=2026-01-01`: inyecciones publicadas desde enero.

La lista completa de parámetros está en `packages/core/src/filters.ts`. Los parámetros inválidos se ignoran y se avisan.

Cada ficha (`/amenaza/<id>`) se puede exportar en JSON, Markdown, CSV y STIX 2.1 (`/amenaza/<id>/exportar?formato=stix`).
Los IoCs se muestran desactivados (`hxxp://ejemplo[.]com`); van sin desactivar solo en JSON y STIX, que son formatos para herramientas.

## Tiempo real

El worker guarda cada evento (amenaza nueva, agregada a KEV, corrida de una fuente) en la tabla `platform_event`
y avisa por Redis. La web los manda al navegador por Server-Sent Events (`/api/eventos`):

- El panel muestra las amenazas nuevas arriba de la lista "En vivo" sin recargar.
- El listado avisa "Hay N amenazas nuevas" y las muestra cuando lo pedís (no reordena la tabla mientras leés).
- El estado de fuentes se actualiza solo al terminar cada corrida.

Sin Redis también funciona: la web lee la tabla cada 3 segundos mientras alguien está conectado. Al reconectarse,
el navegador manda `Last-Event-ID` y recibe lo que se perdió. Los eventos se guardan 7 días.
Para verlo en acción sin Docker, dejá la web abierta en `/panel` y corré una fuente desde otra terminal:

```bash
pnpm --filter @threatpulse/worker run-source osv cve-org
```

## Usuarios, watchlists y alertas

Hay un solo usuario administrador, definido por variables de entorno (nunca en el código ni en la base):

```bash
pnpm --filter @threatpulse/web hash-password     # pide la contraseña sin mostrarla e imprime el hash
```

En `.env`: `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH` (el hash de arriba) y `AUTH_SECRET` (`openssl rand -base64 32`;
también cifra la configuración de los canales en la base). El login permite 5 intentos fallidos cada 15 minutos
por IP y la sesión dura 8 horas.

En **Mi espacio** (`/mis`):

- **Mis vistas**: búsquedas guardadas del listado (botón "Guardar vista" con filtros activos).
- **Siguiendo**: amenazas que seguís desde su ficha; avisa si pasan a KEV, aparece un exploit o sale el parche.
- **Watchlists**: subí o pegá `package.json`, `package-lock.json`, `requirements.txt`, `pom.xml` o `go.mod`
  (hasta 2 MB y 3000 paquetes). Se cruzan con los rangos afectados: "Afectada" si tu versión cae en el rango,
  "Revisar" si no fijaste versión. Solo se leen nombres y versiones; no se ejecuta nada.
- **Alertas**: canales (email, Telegram, Slack, Discord o webhook genérico firmado con HMAC en
  `x-threatpulse-signature`) y reglas que combinan filtros del listado, una watchlist y lo que seguís.
  El worker revisa cada 30 segundos, agrupa hasta 25 amenazas por mensaje, no repite avisos y reintenta
  (1 min, 5 min, 30 min, 2 h) si un canal falla. Los webhooks no pueden apuntar a IPs privadas.

Para el email, `SMTP_URL` (por ejemplo `smtps://usuario:clave@smtp.proveedor.com:465`) y `MAIL_FROM`. En desarrollo,
`docker compose up -d mailpit` atrapa los correos y los muestra en http://localhost:8025. Sin Docker ni Redis,
las alertas se evalúan y envían con:

```bash
pnpm --filter @threatpulse/worker alerts
```

## API pública y feeds

API REST de solo lectura en `/api/v1`, sin autenticación, con 60 pedidos por minuto por IP (`API_RATE_LIMIT`).
La documentación está en `/desarrolladores` y la especificación OpenAPI 3.1 en `/api/v1/openapi.json`.

```bash
curl "http://localhost:3000/api/v1/amenazas?eco=PyPI&kev=yes&cvssMin=7&limit=20"   # mismos filtros que la web
curl "http://localhost:3000/api/v1/amenazas?…&cursor=<next_cursor>"                 # página siguiente
curl "http://localhost:3000/api/v1/amenazas?sort=updated&updated_since=2026-12-01T00:00:00Z"
curl "http://localhost:3000/api/v1/amenazas/cve-2021-44228"                         # ficha completa
curl "http://localhost:3000/api/v1/fuentes"
```

- Paginación por cursor: seguí `pagination.next_cursor` (o `next_url`) hasta que `has_more` sea `false`.
- Un parámetro inválido o desconocido da 400 con el detalle; pasado el límite, 429 con `Retry-After`.
- Los IoCs vienen desactivados en `value_defanged` y sin tocar en `value` (para herramientas).
- Detrás de un proxy inverso, `TRUST_PROXY_HOPS` dice cuántos hay, para tomar la IP real de `X-Forwarded-For`.

Feeds RSS 2.0 y Atom con cualquier combinación de filtros: `/feeds/rss.xml?kev=yes&sev=critical` o
`/feeds/atom.xml?eco=npm` (el listado tiene el enlace "RSS de esta búsqueda"). Cada vista guardada tiene además
su feed privado en Mi espacio → Mis vistas, con un enlace secreto que se puede regenerar.

## Resúmenes con IA (opcional)

Con `ANTHROPIC_API_KEY` en `.env`, el worker usa la API de Claude (`AI_MODEL`, por defecto `claude-opus-5-5`) para
escribir un resumen en español y de 1 a 5 pasos sugeridos para las amenazas de prioridad P1 a P3 (`AI_BANDS`),
hasta 20 por pasada cada 10 minutos (`AI_MAX_PER_RUN`). Sin clave no se llama a nada.

- Todo lo generado se muestra etiquetado ("Generado con IA", con modelo y fecha), aparte de los datos de las fuentes,
  y en la API como `ai_summary` y remediaciones con `origin: "ai"`.
- El texto de las fuentes se le pasa al modelo como datos, no como instrucciones; lo que vuelve se valida con un
  esquema, se acota y se le desactivan URLs, dominios e IPs.
- Solo se vuelve a generar si cambian los datos que se le pasan al modelo, así que cada amenaza cuesta una llamada
  hasta que cambie. `AI_ENABLED=0` apaga la generación y oculta los resúmenes en la web.
- Si el modelo declina, la API reintenta con otro dentro del mismo pedido (fallback del lado del servidor).

Sin Docker ni Redis, una pasada a mano:

```bash
pnpm --filter @threatpulse/worker ai
```

## Fuentes

| Nivel | Fuentes | Cómo se leen |
| --- | --- | --- |
| A | CISA KEV, CVE.org, NVD, OSV, GitHub Advisory Database | API y descargas oficiales |
| A | Microsoft MSRC, Cisco PSIRT, Red Hat, Siemens ProductCERT | CSAF 2.0 (`changes.csv` o ROLIE) |
| A | Palo Alto Networks, Fortinet, Chrome Releases, Oracle, Ubuntu USN, Debian DSA, CERT/CC, CERT-EU, NCSC UK, INCIBE-CERT | RSS/Atom de avisos |
| B | Cisco Talos, Unit 42, Securelist, ESET, Check Point Research, SANS ISC | RSS de investigación |
| B | abuse.ch ThreatFox, URLhaus, MalwareBazaar | API (requiere `ABUSECH_AUTH_KEY`, gratuita en auth.abuse.ch) |
| B | Exploit-DB | índice CSV oficial: **solo metadatos y enlace**, nunca el código |
| C | BleepingComputer, The Hacker News, SecurityWeek, The Record, Dark Reading, Krebs on Security | RSS de medios |
| D | Repositorios de GitHub que dicen ser PoC de un CVE | API de búsqueda: solo metadatos, marcados "sin verificar" |

Reglas que siguen todos los conectores: User-Agent identificable, `robots.txt` respetado, caché con ETag/If-Modified-Since,
backoff ante 429/5xx, validación con zod, límites de tamaño y timeouts. De los medios y blogs **no se guarda el artículo**:
solo título, fecha, enlace y un resumen propio. Una fuente que falla se registra y se pausa tras 5 fallas seguidas, sin frenar a las demás.

### Correlación

- **Por identificador**: si dos reportes comparten un CVE, GHSA, etc., son la misma amenaza (y se fusionan si estaban separadas).
- **Por mención**: una nota que menciona CVEs se cuelga de cada uno sin fusionarlos entre sí. Exploit-DB y los PoCs de GitHub solo se cuelgan de CVEs que ya existen.
- **Por IoCs**: un reporte sin identificador conocido que comparte un hash (o dos IPs/dominios/URLs) con otra amenaza se une a ella.
- **Por similitud**: notas sin identificador oficial con títulos parecidos (pg_trgm ≥ 0,55, últimos 21 días) quedan como propuesta para revisión manual:

```bash
pnpm --filter @threatpulse/worker dedup                 # lista las propuestas pendientes
pnpm --filter @threatpulse/worker dedup merge <id>      # fusiona
pnpm --filter @threatpulse/worker dedup reject <id>     # descarta
```

La confianza cuenta cada publicador de nivel A o B por separado, pero todos los medios y señales (C y D) suman como una sola fuente,
porque suelen repetir lo mismo. Si todas las fuentes son de nivel D, la amenaza se muestra como **señal temprana, no confirmada** y su confianza tiene un tope de 35.

## Agregar una fuente

Antes de sumar una fuente, revisá sus términos de uso y su `robots.txt`, y preferí su API o su feed al scraping.

**Un feed RSS/Atom o un proveedor CSAF**: alcanza con una entrada en `FEEDS` (`connectors/feed-sources.ts`) o en
`CSAF_PROVIDERS` (`connectors/csaf.ts`), con su `tier`, `publisher` e intervalo. Sumá un fixture real del feed y
un caso en `test/feeds.test.ts` o `test/csaf.test.ts`.

**Otro tipo de fuente**:

1. Crear `packages/connectors/src/connectors/<fuente>.ts` que exporte un `SourceConnector`:
   - `meta`: `id` (minúsculas con guiones), `name`, `homepage`, `termsUrl`, `kind`, `tier` (A oficial, B investigación,
     C medios, D señales sin verificar), `baseTrust`, `publisher` (dos fuentes del mismo publicador no se cuentan como
     independientes), `every` (`"1h"`), `rateLimit`, y `apiKeyEnv`/`requiresKey`/`attribution` si corresponde.
   - `fetch(ctx)`: pide con `ctx.http` (nunca `fetch` directo: así hereda User-Agent, caché, backoff y límites) y
     devuelve páginas con un cursor para seguir desde ahí en la próxima corrida.
   - `parse(page)`: valida cada registro con un esquema zod; los inválidos se rechazan de a uno sin frenar el resto.
   - `normalize(item)`: devuelve el reporte común (identificadores, título, resumen propio en texto plano, fechas,
     paquetes afectados, IoCs y `claims` como CVSS, KEV, explotación o parche).
2. Guardar respuestas reales (recortadas) en `packages/connectors/test/fixtures/` y escribir el test del parser.
   El CI exige cobertura mínima y que los metadatos cumplan las reglas de `test/registry.test.ts`.
3. Sumarlo al registro en `packages/connectors/src/registry.ts`. El worker lo programa solo, en los dos modos.
4. Si la fuente necesita clave, agregarla a `.env.example`, a `apps/worker/src/env.ts` y al workflow
   `.github/workflows/worker.yml`. Si exige atribución, sumarla en `meta.attribution` y en la sección de abajo.
5. Probarla contra la fuente real: `pnpm --filter @threatpulse/worker run-source <id>`.

## Atribución

This product uses the NVD API but is not endorsed or certified by the NVD. EPSS es de FIRST.org. Los datos de CISA KEV, CVE.org, GitHub Advisory Database, OSV.dev, abuse.ch, Exploit-DB y de cada fabricante, CERT, blog y medio enlazado pertenecen a sus respectivos publicadores y se usan según sus términos.
