/**
 * Revisión manual de posibles duplicados:
 *   pnpm --filter @threatpulse/worker dedup            # lista las propuestas pendientes
 *   pnpm --filter @threatpulse/worker dedup merge <id> # fusiona
 *   pnpm --filter @threatpulse/worker dedup reject <id>
 */
import { getPrisma } from "@threatpulse/db";
import { resolveCandidate } from "./pipeline.js";

const prisma = getPrisma();
const [action, id] = process.argv.slice(2);
if (action === "merge" || action === "reject") {
  if (!id) throw new Error("Falta el id de la propuesta");
  await resolveCandidate(prisma, id, action);
  console.log(action === "merge" ? "Fusionadas." : "Descartada.");
} else {
  const pending = await prisma.dedupCandidate.findMany({ where: { status: "pending" }, orderBy: { similarity: "desc" }, take: 100 });
  const ids = [...new Set(pending.flatMap((p) => [p.threatA, p.threatB]))];
  const titles = new Map((await prisma.threat.findMany({ where: { id: { in: ids } }, select: { id: true, title: true, slug: true } })).map((t) => [t.id, t]));
  for (const p of pending) {
    console.log(`${p.id}  ${Math.round(p.similarity * 100)} %\n  A: ${titles.get(p.threatA)?.title} (${titles.get(p.threatA)?.slug})\n  B: ${titles.get(p.threatB)?.title} (${titles.get(p.threatB)?.slug})`);
  }
  if (!pending.length) console.log("No hay propuestas pendientes.");
}
await prisma.$disconnect();
