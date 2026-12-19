import path from "node:path";
import type { NextConfig } from "next";
import createNextIntlPlugin from "next-intl/plugin";
import { API_CSP } from "./lib/csp";

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-site" },
  // Los navegadores la ignoran en HTTP; en producción con HTTPS obliga a no volver a HTTP por 2 años.
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
];

const config: NextConfig = {
  output: "standalone",
  // Monorepo: el trazado de dependencias parte de la raíz para incluir los paquetes del workspace.
  outputFileTracingRoot: path.join(import.meta.dirname, "../.."),
  poweredByHeader: false,
  // No generar AGENTS.md en desarrollo.
  agentRules: false,
  // Las watchlists aceptan manifiestos de hasta 2 MB.
  experimental: { agentUpgrade: false, serverActions: { bodySizeLimit: "3mb" } },
  async headers() {
    return [
      // La CSP de las páginas la arma proxy.ts con un nonce por request.
      { source: "/:path*", headers: securityHeaders },
      { source: "/api/:path*", headers: [{ key: "Content-Security-Policy", value: API_CSP }] },
      { source: "/feeds/:path*", headers: [{ key: "Content-Security-Policy", value: API_CSP }] },
    ];
  },
};

export default createNextIntlPlugin("./i18n/request.ts")(config);
