// Genera ADMIN_PASSWORD_HASH. La contraseña se lee sin mostrarla, nunca por argumento (quedaría en el historial).
//   pnpm --filter @threatpulse/web hash-password
import { randomBytes, scryptSync } from "node:crypto";
import { createInterface } from "node:readline";

const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
rl._writeToOutput = (s) => {
  if (s.includes("Contraseña")) process.stdout.write(s);
};
rl.question("Contraseña (mínimo 12 caracteres): ", (pw) => {
  rl.close();
  process.stdout.write("\n");
  if (pw.length < 12) {
    console.error("Muy corta: usá al menos 12 caracteres.");
    process.exit(1);
  }
  const N = 2 ** 15, r = 8, p = 1;
  const salt = randomBytes(16);
  const key = scryptSync(pw, salt, 32, { N, r, p, maxmem: 64 * 1024 * 1024 });
  const hash = ["scrypt", N, r, p, salt.toString("base64url"), key.toString("base64url")].join(":");
  console.log(`ADMIN_PASSWORD_HASH=${hash}`);
});
