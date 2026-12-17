/**
 * Ecosistemas de paquetes canónicos (nombres de OSV) y su lenguaje principal.
 * GitHub Advisory usa otros nombres; se traducen con fromGhsaEcosystem().
 */
export const ECOSYSTEMS = {
  npm: { label: "npm", languages: ["javascript", "typescript"] },
  PyPI: { label: "PyPI", languages: ["python"] },
  Maven: { label: "Maven", languages: ["java", "kotlin", "scala"] },
  NuGet: { label: "NuGet", languages: ["csharp"] },
  Go: { label: "Go modules", languages: ["go"] },
  "crates.io": { label: "crates.io", languages: ["rust"] },
  RubyGems: { label: "RubyGems", languages: ["ruby"] },
  Packagist: { label: "Packagist (Composer)", languages: ["php"] },
  Pub: { label: "Pub", languages: ["dart"] },
  Hex: { label: "Hex", languages: ["elixir", "erlang"] },
  SwiftURL: { label: "SwiftPM", languages: ["swift"] },
  CocoaPods: { label: "CocoaPods", languages: ["swift", "objective-c"] },
  "GitHub Actions": { label: "GitHub Actions", languages: [] },
  ConanCenter: { label: "Conan", languages: ["c", "cpp"] },
} as const satisfies Record<string, { label: string; languages: readonly string[] }>;

export type Ecosystem = keyof typeof ECOSYSTEMS;

export const LANGUAGES = {
  javascript: "JavaScript",
  typescript: "TypeScript",
  python: "Python",
  java: "Java",
  kotlin: "Kotlin",
  scala: "Scala",
  csharp: "C#",
  go: "Go",
  rust: "Rust",
  php: "PHP",
  ruby: "Ruby",
  c: "C",
  cpp: "C++",
  swift: "Swift",
  "objective-c": "Objective-C",
  dart: "Dart",
  elixir: "Elixir",
  erlang: "Erlang",
} as const;
export type Language = keyof typeof LANGUAGES;

const GHSA_TO_OSV: Record<string, Ecosystem> = {
  npm: "npm",
  pip: "PyPI",
  maven: "Maven",
  nuget: "NuGet",
  go: "Go",
  rust: "crates.io",
  rubygems: "RubyGems",
  composer: "Packagist",
  pub: "Pub",
  erlang: "Hex",
  swift: "SwiftURL",
  actions: "GitHub Actions",
};

export function fromGhsaEcosystem(eco: string): Ecosystem | undefined {
  return GHSA_TO_OSV[eco.toLowerCase()];
}

/**
 * Normaliza un ecosistema de OSV. Los de distribuciones Linux ("Debian:12", "Ubuntu:22.04:LTS")
 * se conservan tal cual; el resto se mapea a la forma canónica.
 */
export function normalizeEcosystem(eco: string | undefined | null): string | undefined {
  if (!eco) return undefined;
  const base = eco.split(":")[0] ?? eco;
  const known = (Object.keys(ECOSYSTEMS) as Ecosystem[]).find((k) => k.toLowerCase() === base.toLowerCase());
  return known ?? eco;
}

export function primaryLanguage(eco: string | undefined | null): Language | undefined {
  if (!eco) return undefined;
  const entry = ECOSYSTEMS[eco as Ecosystem];
  return entry?.languages[0];
}

const LINUX_DISTROS = ["debian", "ubuntu", "alpine", "red hat", "redhat", "rocky linux", "almalinux", "suse", "opensuse", "wolfi", "chainguard", "mageia", "photon os", "azure linux"];

/** Plataformas deducidas de un CPE o de un ecosistema de distro. */
export function platformsFrom(input: { cpe?: string; ecosystem?: string; vendor?: string; product?: string }): string[] {
  const out = new Set<string>();
  const eco = input.ecosystem?.toLowerCase() ?? "";
  if (LINUX_DISTROS.some((d) => eco.startsWith(d))) out.add("linux");
  if (eco === "android") out.add("android");

  const cpe = input.cpe?.toLowerCase();
  const [, , part, vendor = input.vendor?.toLowerCase() ?? "", product = input.product?.toLowerCase() ?? ""] = cpe?.split(":") ?? [];
  const v = vendor || (input.vendor ?? "").toLowerCase();
  const p = product || (input.product ?? "").toLowerCase();

  if (v === "microsoft" && p.startsWith("windows")) out.add("windows");
  if (p === "linux_kernel" || p === "linux") out.add("linux");
  if (v === "apple" && (p === "macos" || p === "mac_os_x" || p === "mac_os")) out.add("macos");
  if (v === "apple" && (p === "iphone_os" || p === "ipados" || p === "ios")) out.add("ios");
  if (v === "google" && p === "android") out.add("android");
  if (["fortinet", "paloaltonetworks", "sonicwall", "juniper", "ivanti", "citrix", "f5", "zyxel", "mikrotik", "tp-link", "netgear", "d-link", "ubiquiti", "checkpoint", "watchguard", "sophos"].includes(v)) out.add("network");
  if (v === "cisco" && (p.includes("ios") || p.includes("asa") || p.includes("firepower") || p.includes("adaptive_security"))) out.add("network");
  if (["kubernetes", "docker", "containerd", "runc", "helm", "istio"].some((k) => p.includes(k))) out.add("containers");
  if (["siemens", "schneider-electric", "rockwellautomation", "abb", "moxa", "honeywell", "mitsubishielectric", "ge"].includes(v)) out.add("ics");
  if (part === "h") out.add("iot");
  return [...out];
}
