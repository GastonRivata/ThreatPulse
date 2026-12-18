import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "./generated/prisma/client.js";

export * from "./generated/prisma/client.js";
export * from "./threat-query.js";
export * from "./secrets.js";
export * from "./watchlist.js";
export * from "./notify.js";

export function createPrismaClient(connectionString = process.env.DATABASE_URL): PrismaClient {
  if (!connectionString) throw new Error("DATABASE_URL no está definida");
  const adapter = new PrismaPg({ connectionString });
  return new PrismaClient({ adapter });
}

const globalForPrisma = globalThis as unknown as { __threatpulsePrisma?: PrismaClient };

/** Cliente compartido (uno por proceso). */
export function getPrisma(): PrismaClient {
  globalForPrisma.__threatpulsePrisma ??= createPrismaClient();
  return globalForPrisma.__threatpulsePrisma;
}
