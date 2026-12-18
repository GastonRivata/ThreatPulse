/** Solo rutas internas ("/algo"): evita redirecciones abiertas a otros sitios. */
export function safeBackPath(value: unknown): string {
  const v = typeof value === "string" ? value : "";
  if (!v.startsWith("/") || v.startsWith("//") || v.includes("\\") || /[\r\n]/.test(v)) return "/";
  return v.slice(0, 2000);
}
