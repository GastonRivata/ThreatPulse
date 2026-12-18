import { execFileSync } from "node:child_process";
import path from "node:path";

export default function globalSetup() {
  if (!process.env.TEST_DATABASE_URL) throw new Error("Los tests e2e necesitan TEST_DATABASE_URL");
  execFileSync("pnpm", ["--filter", "@threatpulse/worker", "seed:e2e"], {
    cwd: path.resolve(import.meta.dirname, "../../.."),
    stdio: "inherit",
    env: process.env,
  });
}
