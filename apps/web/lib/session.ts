import "server-only";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/db";
import { safeBackPath } from "@/lib/safe-path";

/** Usuario de la sesión, o null. Verifica que siga existiendo en la base. */
export async function currentUser(): Promise<{ id: string; email: string } | null> {
  const session = await auth();
  const id = session?.user?.id;
  if (!id) return null;
  return prisma.user.findUnique({ where: { id }, select: { id: true, email: true } });
}

/** Para páginas y acciones privadas: sin sesión, manda a ingresar y vuelve a la misma página. */
export async function requireUser(): Promise<{ id: string; email: string }> {
  const user = await currentUser();
  if (user) return user;
  const back = safeBackPath((await headers()).get("x-url") ?? "/mis");
  redirect(`/ingresar?volver=${encodeURIComponent(back)}`);
}
