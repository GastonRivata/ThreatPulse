import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Los tests de integración comparten la base TEST_DATABASE_URL y la vacían al empezar: van de a uno.
    fileParallelism: false,
  },
});
