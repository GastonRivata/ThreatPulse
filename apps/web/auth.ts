import NextAuth, { CredentialsSignin } from "next-auth";
import Credentials from "next-auth/providers/credentials";
import { timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { verifyPassword } from "@/lib/password";
import { forgiveLimits, hitLimits } from "@/lib/limits";
import { clientIp } from "@/lib/rate-limit";

class TooManyAttempts extends CredentialsSignin {
  code = "too_many";
}

const credentials = z.object({ email: z.string().trim().toLowerCase().email().max(200), password: z.string().min(1).max(200) });

const sameText = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

/**
 * Un solo usuario administrador, definido por ADMIN_EMAIL y ADMIN_PASSWORD_HASH (variables de entorno).
 * Sesión en cookie JWT firmada con AUTH_SECRET, 8 horas.
 */
export const { handlers, auth, signIn, signOut } = NextAuth({
  trustHost: true,
  session: { strategy: "jwt", maxAge: 8 * 3600 },
  pages: { signIn: "/ingresar", error: "/ingresar" },
  // Un intento fallido es esperable: una línea de log, sin stack trace (y sin el email ni la contraseña).
  logger: {
    error(error) {
      if ((error as { type?: string }).type === "CredentialsSignin") console.warn(JSON.stringify({ level: "warn", msg: "login fallido", code: (error as { code?: string }).code }));
      else console.error(error);
    },
  },
  providers: [
    Credentials({
      credentials: { email: {}, password: {} },
      async authorize(raw, request) {
        const ip = clientIp(request.headers);
        // 5 intentos fallidos cada 15 minutos por IP y 30 en total: frena la fuerza bruta.
        const limits = await hitLimits([
          { key: `login:${ip}`, max: 5, windowMs: 15 * 60_000 },
          { key: "login:all", max: 30, windowMs: 15 * 60_000 },
        ]);
        if (limits.some((l) => !l.ok)) throw new TooManyAttempts();
        const parsed = credentials.safeParse(raw);
        if (!parsed.success) return null;
        const admin = (process.env.ADMIN_EMAIL ?? "").trim().toLowerCase();
        const passwordOk = await verifyPassword(parsed.data.password, process.env.ADMIN_PASSWORD_HASH);
        if (!admin || !sameText(parsed.data.email, admin) || !passwordOk) return null;
        // Un ingreso correcto no cuenta como intento.
        await forgiveLimits([`login:${ip}`, "login:all"]);
        const user = await prisma.user.upsert({
          where: { email: admin },
          create: { email: admin, lastLoginAt: new Date() },
          update: { lastLoginAt: new Date() },
          select: { id: true, email: true },
        });
        return { id: user.id, email: user.email };
      },
    }),
  ],
  callbacks: {
    jwt({ token, user }) {
      if (user?.id) token.uid = user.id;
      return token;
    },
    session({ session, token }) {
      if (typeof token.uid === "string") session.user.id = token.uid;
      return session;
    },
  },
});
