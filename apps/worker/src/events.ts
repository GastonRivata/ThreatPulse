import type { Redis } from "ioredis";

/** Canal de Redis que la web reenvía por SSE. */
export const EVENTS_CHANNEL = "threatpulse:events";

export type PlatformEvent =
  | { type: "threat.new" | "threat.kev"; threatId: string; slug: string; title: string; at: string }
  | { type: "source.run"; sourceId: string; status: string; created: number; updated: number; at: string };

export interface EventPublisher {
  publish(e: PlatformEvent): Promise<void>;
}

export const nullPublisher: EventPublisher = { async publish() {} };

export function redisPublisher(redis: Redis): EventPublisher {
  return {
    async publish(e) {
      await redis.publish(EVENTS_CHANNEL, JSON.stringify(e));
    },
  };
}
