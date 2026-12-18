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

Fase 3 (obtenidos el 2026-12-17/18):

- `feed-*.xml`, `feed-debian.rdf`: feeds reales de BleepingComputer, Palo Alto PSIRT, CERT/CC (3 entradas), Fortinet (6), Debian DSA (5), CERT-EU y Chrome Releases (2 entradas).
- `csaf-msrc.json`, `csaf-redhat.json`, `csaf-siemens-ssa-579716.json`: documentos CSAF 2.0 reales; en Red Hat se recortó el árbol de productos.
- `csaf-msrc-changes.csv`: primeras líneas del `changes.csv` de MSRC. `csaf-siemens-rolie.json`: feed ROLIE de Siemens con 3 entradas.
- `exploitdb-index.csv`: cabecera y 5 filas del índice oficial `files_exploits.csv` (solo metadatos; el repo no contiene código de exploits).
- `github-poc-search.json`: 5 resultados reales de la búsqueda de repositorios, sin el objeto `owner`.
- `threatfox-doc-sample.json`: **sintético**, armado según la documentación de la API de ThreatFox porque no hay `ABUSECH_AUTH_KEY` en el entorno de desarrollo. Usa direcciones de documentación (198.51.100.0/24, `.example`). Reemplazarlo por una respuesta real cuando haya clave.
