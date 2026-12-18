import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPrismaClient, type PrismaClient } from "@threatpulse/db";
import { dbPublisher, EVENTS_CHANNEL, pruneEvents } from "../src/events.js";

const url = process.env.TEST_DATABASE_URL;

describe.skipIf(!url)("eventos de la plataforma (integración)", () => {
  let prisma: PrismaClient;
  beforeAll(async () => {
    prisma = createPrismaClient(url);
    await prisma.$executeRawUnsafe(`TRUNCATE platform_event`);
  });
  afterAll(async () => prisma?.$disconnect());

  it("guarda el evento y avisa por Redis con su id", async () => {
    const sent: [string, string][] = [];
    const fakeRedis = { publish: async (ch: string, msg: string) => (sent.push([ch, msg]), 1) };
    await dbPublisher(prisma, fakeRedis as never).publish({ type: "source.run", sourceId: "x", status: "success", created: 1, updated: 0, at: "2099-01-01T00:00:00Z" });
    const [row] = await prisma.platformEvent.findMany();
    expect(row).toMatchObject({ type: "source.run", payload: { sourceId: "x", created: 1 } });
    expect(sent).toEqual([[EVENTS_CHANNEL, String(row!.id)]]);
  });

  it("sin Redis o con Redis caído el evento igual queda guardado", async () => {
    const broken = { publish: async () => Promise.reject(new Error("ECONNREFUSED")) };
    await dbPublisher(prisma, broken as never).publish({ type: "source.run", sourceId: "y", status: "failed", created: 0, updated: 0, at: "2099-01-01T00:00:00Z" });
    await dbPublisher(prisma).publish({ type: "source.run", sourceId: "z", status: "success", created: 0, updated: 0, at: "2099-01-01T00:00:00Z" });
    expect(await prisma.platformEvent.count()).toBe(3);
  });

  it("borra los eventos de más de 7 días", async () => {
    await prisma.platformEvent.create({ data: { type: "source.run", payload: {}, createdAt: new Date(Date.now() - 8 * 86_400_000) } });
    expect(await pruneEvents(prisma)).toBe(1);
    expect(await prisma.platformEvent.count()).toBe(3);
  });
});
