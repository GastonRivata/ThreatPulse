import "dotenv/config";
import { defineConfig } from "prisma/config";

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: { path: "prisma/migrations" },
  // prisma generate no se conecta: sin DATABASE_URL (por ejemplo en un build de Vercel) usa un valor de relleno.
  // migrate deploy sí necesita la URL real y falla al no poder conectarse.
  datasource: { url: process.env.DATABASE_URL || "postgresql://build:build@localhost:5432/build" },
});
