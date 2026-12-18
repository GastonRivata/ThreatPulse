/**
 * Evalúa y envía alertas una vez, sin Redis (para desarrollo sin Docker):
 *   pnpm --filter @threatpulse/worker alerts
 */
import { getPrisma } from "@threatpulse/db";
import { evaluateAlerts, sendAlerts } from "./alerts.js";
import { loadEnv } from "./env.js";
import { logger } from "./logger.js";
import { configureProxy } from "./proxy.js";

configureProxy();
const env = loadEnv();
const prisma = getPrisma();
const evaluated = await evaluateAlerts(prisma, logger);
const delivered = await sendAlerts(prisma, env.SITE_URL, logger);
console.log(JSON.stringify({ ...evaluated, ...delivered }));
await prisma.$disconnect();
