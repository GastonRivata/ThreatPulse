# Fixtures

Respuestas reales de cada fuente, recortadas para que los tests sean rápidos.
Se obtuvieron el 2026-12-17. Cambios respecto del original:

- `kev.json`: catálogo KEV real con 9 de sus entradas.
- `ghsa-page.json`: página real de `GET /advisories` (2 advisories de PyPI); se vaciaron `credits` y se acortaron las descripciones.
- `cve-org-*.json`: registros CVE JSON 5.x completos del repo CVEProject/cvelistV5.
- `cve-org-deltalog.json`: las 3 primeras entradas de `deltaLog.json`.
- `osv-*.json`: registros completos del bucket público de OSV.
- `osv-PyPI-modified_id.csv`: primeras 40 líneas del índice de PyPI.
- `nvd-CVE-2026-140117.json`: respuesta completa de la API CVE 2.0 de NVD.
- `nvd-CVE-2021-44228.json`: respuesta real de NVD para Log4Shell, con la configuración de Apache Log4j completa y solo 2 de las otras 19 configuraciones (recortadas a 4 CPE) y 25 referencias.
- `epss-api.json`: respuesta completa de `api.first.org/data/v1/epss` para 3 CVEs.
- `epss-sample.csv.gz`: cabecera y 4 filas reales del CSV diario de EPSS.
