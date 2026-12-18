/**
 * Lectura de manifiestos de dependencias para las watchlists.
 * Solo texto: nunca se ejecuta nada ni se resuelven dependencias por red.
 */

export type ManifestKind = "package.json" | "package-lock.json" | "requirements.txt" | "pom.xml" | "go.mod";

export interface ManifestItem {
  ecosystem: "npm" | "PyPI" | "Maven" | "Go";
  packageName: string;
  /** Versión exacta, si el manifiesto la fija. */
  version?: string;
  /** Lo que dice el manifiesto (rango o versión), para mostrar. */
  spec?: string;
}

export interface ManifestResult {
  kind: ManifestKind;
  items: ManifestItem[];
  /** Líneas o entradas que no se pudieron interpretar (se informan, no frenan la carga). */
  skipped: string[];
}

export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
export const MAX_MANIFEST_ITEMS = 3000;

export class ManifestError extends Error {}

const EXACT_SEMVER = /^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

/** Detecta el tipo por nombre de archivo o, si no, por contenido. */
export function detectManifest(filename: string, text: string): ManifestKind | null {
  const base = filename.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") return "package-lock.json";
  if (base === "package.json") return "package.json";
  if (base === "pom.xml") return "pom.xml";
  if (base === "go.mod") return "go.mod";
  if (/requirements.*\.txt$/.test(base)) return "requirements.txt";
  const t = text.trimStart();
  if (t.startsWith("{")) return /"lockfileVersion"\s*:/.test(t) ? "package-lock.json" : "package.json";
  if (t.startsWith("<")) return "pom.xml";
  if (/^module\s+\S+/m.test(t)) return "go.mod";
  return null;
}

/** Nombre de paquete PyPI normalizado (PEP 503). */
export const normalizePypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");

/** Clave de comparación de nombres de paquete por ecosistema. */
export function packageKey(ecosystem: string, name: string): string {
  return ecosystem === "PyPI" ? normalizePypiName(name) : ecosystem === "Go" ? name : name.toLowerCase();
}

function dedupe(items: ManifestItem[]): ManifestItem[] {
  const map = new Map<string, ManifestItem>();
  for (const i of items) {
    const k = `${i.ecosystem}|${packageKey(i.ecosystem, i.packageName)}`;
    const prev = map.get(k);
    // Con varias versiones del mismo paquete (lockfiles), queda la primera con versión exacta.
    if (!prev || (!prev.version && i.version)) map.set(k, i);
  }
  return [...map.values()].slice(0, MAX_MANIFEST_ITEMS);
}

function parsePackageJson(text: string): ManifestResult {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new ManifestError("package.json no es JSON válido");
  }
  const items: ManifestItem[] = [];
  const skipped: string[] = [];
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = (doc as Record<string, unknown>)?.[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, spec] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof spec !== "string" || !/^(@[\w.-]+\/)?[\w.-]+$/.test(name)) {
        skipped.push(name);
        continue;
      }
      // Dependencias de git, archivos o alias no tienen versión del registro.
      if (/^(git|file|link|workspace|npm|https?):/.test(spec) || spec.includes("/")) {
        skipped.push(`${name}@${spec}`);
        continue;
      }
      const exact = EXACT_SEMVER.exec(spec.trim());
      items.push({ ecosystem: "npm", packageName: name, version: exact?.[1], spec: spec.slice(0, 100) });
    }
  }
  return { kind: "package.json", items: dedupe(items), skipped };
}

function parsePackageLock(text: string): ManifestResult {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new ManifestError("package-lock.json no es JSON válido");
  }
  const items: ManifestItem[] = [];
  const skipped: string[] = [];
  const packages = doc.packages as Record<string, { version?: unknown; link?: unknown }> | undefined;
  if (packages && typeof packages === "object") {
    // lockfileVersion 2 y 3: claves "node_modules/a/node_modules/b".
    for (const [path, info] of Object.entries(packages)) {
      if (!path) continue;
      const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
      if (info?.link || typeof info?.version !== "string") continue;
      if (EXACT_SEMVER.test(info.version)) items.push({ ecosystem: "npm", packageName: name, version: info.version, spec: info.version });
      else skipped.push(`${name}@${info.version}`);
    }
  } else if (doc.dependencies && typeof doc.dependencies === "object") {
    // lockfileVersion 1.
    const walk = (deps: Record<string, { version?: unknown; dependencies?: unknown }>) => {
      for (const [name, info] of Object.entries(deps)) {
        if (typeof info?.version === "string" && EXACT_SEMVER.test(info.version)) items.push({ ecosystem: "npm", packageName: name, version: info.version, spec: info.version });
        if (info?.dependencies && typeof info.dependencies === "object") walk(info.dependencies as Record<string, { version?: unknown }>);
      }
    };
    walk(doc.dependencies as Record<string, { version?: unknown }>);
  } else {
    throw new ManifestError("package-lock.json sin paquetes");
  }
  return { kind: "package-lock.json", items: dedupe(items), skipped };
}

function parseRequirements(text: string): ManifestResult {
  const items: ManifestItem[] = [];
  const skipped: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").replace(/^#.*$/, "").trim();
    if (!line || line.startsWith("-") || /^[a-z+]+:\/\//i.test(line)) {
      if (line) skipped.push(line.slice(0, 100));
      continue;
    }
    const noMarker = line.split(";")[0]!.trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/.exec(noMarker);
    if (!m) {
      skipped.push(line.slice(0, 100));
      continue;
    }
    const spec = m[3]!.replace(/\s+/g, "");
    if (spec.startsWith("@")) {
      skipped.push(line.slice(0, 100));
      continue;
    }
    const exact = /^===?([A-Za-z0-9.!+_-]+)$/.exec(spec);
    items.push({ ecosystem: "PyPI", packageName: normalizePypiName(m[1]!), version: exact?.[1], spec: spec.slice(0, 100) || undefined });
  }
  return { kind: "requirements.txt", items: dedupe(items), skipped };
}

function parsePom(text: string): ManifestResult {
  if (/<!(DOCTYPE|ENTITY)/i.test(text)) throw new ManifestError("pom.xml con DOCTYPE o ENTITY: rechazado");
  const noComments = text.replace(/<!--[\s\S]*?-->/g, "");
  const tag = (block: string, name: string) => new RegExp(`<${name}>\\s*([^<]{1,200}?)\\s*</${name}>`).exec(block)?.[1];
  const props = new Map<string, string>();
  const propsBlock = /<properties>([\s\S]*?)<\/properties>/.exec(noComments)?.[1] ?? "";
  for (const m of propsBlock.matchAll(/<([\w.-]+)>\s*([^<]{1,200}?)\s*<\/\1>/g)) props.set(m[1]!, m[2]!);
  const projectVersion = tag(noComments.replace(/<parent>[\s\S]*?<\/parent>|<dependencies>[\s\S]*<\/dependencies>|<build>[\s\S]*<\/build>/g, ""), "version");
  if (projectVersion) props.set("project.version", projectVersion);

  const items: ManifestItem[] = [];
  const skipped: string[] = [];
  for (const m of noComments.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const group = tag(m[1]!, "groupId");
    const artifact = tag(m[1]!, "artifactId");
    let version = tag(m[1]!, "version");
    if (!group || !artifact) continue;
    const ref = version && /^\$\{([\w.-]+)\}$/.exec(version);
    if (ref) version = props.get(ref[1]!);
    const name = `${group}:${artifact}`;
    if (!version) {
      // Sin versión (la define un BOM o el padre): se sigue el paquete igual.
      items.push({ ecosystem: "Maven", packageName: name });
      continue;
    }
    // [1.0,2.0) y similares son rangos.
    const exact = /^[\w.+-]+$/.test(version);
    items.push({ ecosystem: "Maven", packageName: name, version: exact ? version : undefined, spec: version.slice(0, 100) });
  }
  if (!items.length && !/<project[\s>]/.test(noComments)) throw new ManifestError("No parece un pom.xml");
  return { kind: "pom.xml", items: dedupe(items), skipped };
}

function parseGoMod(text: string): ManifestResult {
  const items: ManifestItem[] = [];
  const skipped: string[] = [];
  const add = (line: string) => {
    const m = /^([\w.\-~/]+)\s+(v[\w.+-]+)/.exec(line.replace(/\/\/.*$/, "").trim());
    if (m) items.push({ ecosystem: "Go", packageName: m[1]!, version: m[2]!.replace(/^v/, ""), spec: m[2] });
    else if (line.trim() && !line.trim().startsWith("//")) skipped.push(line.trim().slice(0, 100));
  };
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (inBlock) {
      if (line === ")") inBlock = false;
      else add(line);
    } else if (/^require\s*\($/.test(line)) inBlock = true;
    else if (line.startsWith("require ")) add(line.slice("require ".length));
  }
  return { kind: "go.mod", items: dedupe(items), skipped };
}

export function parseManifest(filename: string, text: string): ManifestResult {
  if (Buffer.byteLength(text, "utf8") > MAX_MANIFEST_BYTES) throw new ManifestError("El archivo supera 2 MB");
  const kind = detectManifest(filename, text);
  switch (kind) {
    case "package.json": return parsePackageJson(text);
    case "package-lock.json": return parsePackageLock(text);
    case "requirements.txt": return parseRequirements(text);
    case "pom.xml": return parsePom(text);
    case "go.mod": return parseGoMod(text);
    default: throw new ManifestError("Formato no reconocido: subí package.json, package-lock.json, requirements.txt, pom.xml o go.mod");
  }
}
