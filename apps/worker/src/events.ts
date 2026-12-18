import type { Redis } from "ioredis";
import type { PrismaClient } from "@threatpulse/db";

/**
 * Canal de Redis donde se avisa que hay eventos nuevos. El aviso es solo un "despertador":
 * los eventos se guardan en la tabla platform_event y la web los lee de ahí, así un cliente
 * que se reconecta recibe lo que se perdió y todo funciona también sin Redis (CLI, desarrollo).
 */
export const EVENTS_CHANNEL = "threatpulse:events";

/** Cuántos días se guardan los eventos. */
export const EVENTS_KEEP_DAYS = 7;

export type PlatformEvent =
  | { type: "threat.new" | "threat.kev" | "threat.exploit" | "threat.patch"; threatId: string; slug: string; title: string; at: string }
  | { type: "watchlist.updated"; watchlistId: string; at: string }
  | { type: "rule.created"; ruleId: string; at: string }
  | { type: "source.run"; sourceId: string; status: string; created: number; updated: number; at: string };

export interface EventPublisher {
  publish(e: PlatformEvent): Promise<void>;
}

export const nullPublisher: EventPublisher = { async publish() {} };

export function dbPublisher(prisma: PrismaClient, redis?: Redis): EventPublisher {
  return {
    async publish(e) {
      const { type, ...payload } = e;
      const row = await prisma.platformEvent.create({ data: { type, payload }, select: { id: true } });
      // Si Redis no está, la web igual los encuentra en su próximo sondeo.
      await redis?.publish(EVENTS_CHANNEL, String(row.id)).catch(() => undefined);
    },
  };
}

export async function pruneEvents(prisma: PrismaClient, now = new Date()): Promise<number> {
  const { count } = await prisma.platformEvent.deleteMany({ where: { createdAt: { lt: new Date(now.getTime() - EVENTS_KEEP_DAYS * 86_400_000) } } });
  return count;
}
