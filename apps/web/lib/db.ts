import "server-only";
import { getPrisma, type PrismaClient } from "@threatpulse/db";

/** Cliente perezoso: se crea en la primera consulta, no al importar (next build no tiene base). */
export const prisma = new Proxy({} as PrismaClient, {
  get(_target, prop) {
    const client = getPrisma();
    const value = Reflect.get(client, prop, client);
    return typeof value === "function" ? value.bind(client) : value;
  },
});
