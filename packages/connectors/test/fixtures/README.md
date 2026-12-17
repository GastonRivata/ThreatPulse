# Fixtures

Respuestas reales de cada fuente, recortadas para que los tests sean rápidos.
Se obtuvieron el 2026-12-17. Cambios respecto del original:

- `kev.json`: catálogo KEV real con 9 de sus entradas.
- `ghsa-page.json`: página real de `GET /advisories` (2 advisories de PyPI); se vaciaron `credits` y se acortaron las descripciones.
- `cve-org-*.json`: registros CVE JSON 5.x completos del repo CVEProject/cvelistV5.
- `cve-org-deltalog.json`: las 3 primeras entradas de `deltaLog.json`.
- `osv-*.json`: registros completos del bucket público de OSV.
- `osv-PyPI-modified_id.csv`: primeras 40 líneas del índice de PyPI.
