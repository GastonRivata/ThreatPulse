import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Cobertura mínima de los parsers y la lógica de normalización: el CI falla si baja.
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/index.ts"],
      reporter: ["text-summary"],
      thresholds: { lines: 90, branches: 65 },
    },
  },
});
