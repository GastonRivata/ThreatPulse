import type { SourceConnector } from "./types.js";
import { cveOrgConnector } from "./connectors/cve-org.js";
import { epssConnector } from "./connectors/epss.js";
import { ghsaConnector } from "./connectors/ghsa.js";
import { kevConnector } from "./connectors/kev.js";
import { nvdConnector } from "./connectors/nvd.js";
import { osvConnector } from "./connectors/osv.js";
import { malwareBazaarConnector, threatFoxConnector, urlhausConnector } from "./connectors/abusech.js";
import { csafConnectors } from "./connectors/csaf.js";
import { exploitDbConnector } from "./connectors/exploitdb.js";
import { feedConnectors } from "./connectors/feed-sources.js";
import { githubPocConnector } from "./connectors/github-poc.js";

/**
 * Registro de conectores. Para agregar una fuente: crear el módulo en ./connectors,
 * sus fixtures y tests, y sumarlo acá. El worker la programa automáticamente.
 * El orden importa en el primer arranque: primero las fuentes rápidas, para que haya datos visibles enseguida.
 */
export const connectors: SourceConnector<any, any>[] = [
  kevConnector,
  epssConnector,
  ghsaConnector,
  osvConnector,
  cveOrgConnector,
  nvdConnector,
  // Fase 3: fabricantes, CERTs, investigación, medios y señales.
  ...csafConnectors,
  ...feedConnectors,
  exploitDbConnector,
  threatFoxConnector,
  urlhausConnector,
  malwareBazaarConnector,
  githubPocConnector,
];

export function getConnector(id: string): SourceConnector<any, any> | undefined {
  return connectors.find((c) => c.meta.id === id);
}
