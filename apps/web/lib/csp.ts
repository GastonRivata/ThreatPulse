/** CSP estricta con nonce por request. Los scripts sin nonce (inyectados) no se ejecutan. */
export function buildCsp(nonce: string, dev = false): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    // En desarrollo Next inyecta estilos sin nonce (recarga en caliente).
    `style-src 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/** CSP de las rutas /api: no sirven HTML. */
export const API_CSP = "default-src 'none'; frame-ancestors 'none'";
