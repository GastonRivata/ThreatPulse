import type { Metadata } from "next";
import Link from "next/link";
import { es } from "@/messages/es";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "ThreatPulse", template: "%s · ThreatPulse" },
  description: "Amenazas y vulnerabilidades de ciberseguridad, con fuente y nivel de confianza.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es">
      <body className="min-h-screen bg-white text-zinc-900 antialiased dark:bg-zinc-950 dark:text-zinc-100">
        <header className="border-b border-zinc-200 dark:border-zinc-800">
          <nav className="mx-auto flex max-w-7xl items-center gap-6 px-4 py-3" aria-label="Principal">
            <Link href="/" className="font-semibold tracking-tight">
              {es.appName}
            </Link>
            <Link href="/" className="text-sm text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-white">
              {es.nav.threats}
            </Link>
            <Link href="/fuentes" className="text-sm text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-white">
              {es.nav.sources}
            </Link>
          </nav>
        </header>
        <main className="mx-auto max-w-7xl px-4 py-6">{children}</main>
        <footer className="mx-auto max-w-7xl px-4 py-8 text-xs text-zinc-500">
          <p>This product uses the NVD API but is not endorsed or certified by the NVD.</p>
          <p>EPSS: FIRST.org (https://www.first.org/epss). Datos de CISA KEV, CVE.org, GitHub Advisory Database y OSV.dev.</p>
        </footer>
      </body>
    </html>
  );
}
