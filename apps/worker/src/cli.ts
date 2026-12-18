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
import { evaluateAlerts, sendAlerts } from "./alerts.js";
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
const events = dbPublisher(prisma);
for (;;) {
  const { processed, events: evs } = await rescorePending(prisma, metas, { limit: 500 });
  for (const e of evs) await events.publish({ type: `threat.${e.kind}`, threatId: e.threatId, slug: e.slug, title: e.title, at: new Date().toISOString() });
  if (processed === 0) break;
}
// Sin worker corriendo, las alertas se evalúan y envían al final de cada corrida manual.
await evaluateAlerts(prisma, logger);
await sendAlerts(prisma, env.SITE_URL, logger);
await prisma.$disconnect();
