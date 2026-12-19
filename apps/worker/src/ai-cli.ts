/**
 * Genera resúmenes con IA una vez, sin Redis:
 *   pnpm --filter @threatpulse/worker ai
 * Necesita ANTHROPIC_API_KEY; sin ella no hace nada.
 */
import { getPrisma } from "@threatpulse/db";
import { aiConfig, summarizePending } from "./ai.js";
import { logger } from "./logger.js";
import { configureProxy } from "./proxy.js";

configureProxy();
const cfg = aiConfig();
if (!cfg.enabled) {
  console.log(JSON.stringify({ enabled: false, reason: "Falta ANTHROPIC_API_KEY (o AI_ENABLED=0)" }));
} else {
  const prisma = getPrisma();
  console.log(JSON.stringify({ enabled: true, model: cfg.model, ...(await summarizePending(prisma, logger, cfg)) }));
  await prisma.$disconnect();
}
