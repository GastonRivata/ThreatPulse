import { prisma } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await prisma.$queryRaw`SELECT 1`;
    return Response.json({ ok: true });
  } catch (err) {
    console.error("health: la base no responde", (err as Error).message);
    return Response.json({ ok: false }, { status: 503 });
  }
}
