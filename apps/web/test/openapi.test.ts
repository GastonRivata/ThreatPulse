import { filtersSchema } from "@threatpulse/core";
import { describe, expect, it } from "vitest";
import { FILTER_PARAMS, openApiSpec } from "@/lib/openapi";

describe("OpenAPI", () => {
  it("documenta todos los filtros del listado (menos la paginación por página)", () => {
    const documented = FILTER_PARAMS.map((p) => p.name).sort();
    const filters = Object.keys(filtersSchema.shape).filter((k) => k !== "page").sort();
    expect(documented).toEqual(filters);
  });

  it("es OpenAPI 3.1 con las rutas públicas y referencias que existen", () => {
    const spec = openApiSpec("https://threatpulse.test");
    expect(spec.openapi).toBe("3.1.0");
    expect(Object.keys(spec.paths)).toEqual(["/amenazas", "/amenazas/{id}", "/fuentes"]);
    const refs = [...JSON.stringify(spec).matchAll(/"\$ref":"#\/components\/schemas\/(\w+)"/g)].map((m) => m[1]);
    for (const r of refs) expect(spec.components.schemas).toHaveProperty(r!);
  });
});
