# Criterios de aceptación: recorrido de punta a punta (fase 7)

Cada criterio del plan, con la prueba automática que lo cubre. Todos corren en el CI (`.github/workflows/ci.yml`).
Resultado local del 19 de diciembre de 2026: tipos OK en los 5 paquetes; tests unitarios e integración
core 48, conectores 104, web 33, worker 34; Playwright 30 de 30 (26 en modo SSE y 4 en modo consulta).

| Fase | Criterio | Prueba | Estado |
| --- | --- | --- | --- |
| 1 | Cada conector parsea respuestas reales | `packages/connectors/test/*.test.ts` con fixtures reales; cobertura de parsers 97 % de líneas (mínimo exigido 90 %) | ✅ |
| 1 | Listado con conteos por fuente | `e2e/threats.spec.ts` y `/fuentes` | ✅ |
| 2 | "Python + PyPI + explotada + CVSS ≥ 7" desde el panel, con URL compartible | `e2e/threats.spec.ts` › criterio: Python + PyPI… | ✅ |
| 2 | IoCs desactivados, nunca enlaces; HTML externo como texto | `e2e/threats.spec.ts` (ficha y exportaciones), `e2e/v1-api-feeds-ia.spec.ts` (API) | ✅ |
| 3 | Una noticia de medio se cuelga de su CVE y se recalcula la confianza | `apps/worker/test/fase3.int.test.ts` | ✅ |
| 3 | Una fuente caída no frena a las demás | `fase3.int.test.ts` y la pasada real del worker: GitHub Advisories respondió 403 y las otras 36 fuentes siguieron | ✅ |
| 3 | Exploit-DB y PoCs: solo metadatos, nunca código | `fase3.int.test.ts`, `misc.test.ts` | ✅ |
| 4 | Forzar un job y ver la amenaza en el panel sin recargar | `e2e/tiempo-real.spec.ts`, por SSE y en modo consulta (como en Vercel) | ✅ |
| 5 | Subir un manifiesto con una versión vulnerable y recibir la alerta en Mailpit | `e2e/usuarios.spec.ts` | ✅ |
| 6 | Con y sin `ANTHROPIC_API_KEY` | `e2e/v1-api-feeds-ia.spec.ts` › resúmenes con IA (servidor falso de la API, sin costo) | ✅ |
| 6 | La API por curl y los feeds en un lector RSS | `e2e/v1-api-feeds-ia.spec.ts`; feeds validados con feedparser | ✅ |
| 7 | Revisión de seguridad: CSP, headers, SSRF, límites | `e2e/seguridad.spec.ts`, `apps/worker/test/notify.test.ts`, `apps/web/test/limits.test.ts` | ✅ |
| 7 | Datos visibles en menos de 10 minutos | Pasada real del worker: KEV, EPSS, OSV, NVD, CSAF y los feeds terminaron en 4 minutos; CVE.org siguió en la pasada siguiente | ✅ |
| 7 | CI en verde | GitHub Actions en el PR de la fase 7 | ver PR |
