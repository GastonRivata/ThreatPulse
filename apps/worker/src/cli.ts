/**
 * Corre una fuente una vez, sin Redis. Útil para probar un conector. Los eventos quedan en la base,
 * así que la web los muestra en vivo igual que los del worker:
 *   pnpm --filter @threatpulse/worker run-source cisa-kev
 */
import { connectors, getConnector } from "@threatpulse/connectors";
import { getPrisma } from "@threatpulse/db";
import { loadEnv } from "./env.js";
import { dbPublisher } from "./events.js";
import { logger } from "./logger.js";
import { rescorePending, seedCwes } from "./pipeline.js";
import { configureProxy } from "./proxy.js";
import { runSource, syncSources } from "./runner.js";

configureProxy();
const ids = process.argv.slice(2);
if (ids.length === 0) {
  console.error(`Uso: run-source <fuente...>\nFuentes: ${connectors.map((c) => c.meta.id).join(", ")}`);
  process.exit(1);
}
const env = loadEnv();
const prisma = getPrisma();
const metas = new Map(connectors.map((c) => [c.meta.id, c.meta]));
await syncSources(prisma, connectors, env);
await seedCwes(prisma);
for (const id of ids) {
  const c = getConnector(id);
  if (!c) throw new Error(`Fuente desconocida: ${id}`);
  const s = await runSource({ prisma, env, log: logger, events: dbPublisher(prisma), metas }, c, "manual");
  console.log(JSON.stringify(s));
}
for (;;) {
  const { processed } = await rescorePending(prisma, metas, { limit: 500 });
  if (processed === 0) break;
}
await prisma.$disconnect();
