import type { HttpClient } from "./http.js";

interface Rules {
  allow: string[];
  disallow: string[];
}

/** Reglas de robots.txt para nuestro User-Agent (o "*"). Implementa prefijos, "*" y "$". */
export function parseRobots(text: string, agent = "threatpulse"): Rules {
  const groups: { agents: string[]; rules: Rules }[] = [];
  let current: { agents: string[]; rules: Rules } | null = null;
  let lastWasAgent = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    const m = /^([a-z-]+)\s*:\s*(.*)$/i.exec(line);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const value = m[2]!.trim();
    if (key === "user-agent") {
      if (!current || !lastWasAgent) {
        current = { agents: [], rules: { allow: [], disallow: [] } };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
      continue;
    }
    lastWasAgent = false;
    if (!current) continue;
    if (key === "allow" && value) current.rules.allow.push(value);
    if (key === "disallow" && value) current.rules.disallow.push(value);
  }
  const specific = groups.filter((g) => g.agents.some((a) => a !== "*" && agent.toLowerCase().includes(a)));
  const chosen = specific.length ? specific : groups.filter((g) => g.agents.includes("*"));
  return { allow: chosen.flatMap((g) => g.rules.allow), disallow: chosen.flatMap((g) => g.rules.disallow) };
}

function matches(pattern: string, path: string): number {
  const anchored = pattern.endsWith("$");
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const re = new RegExp(`^${body.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}${anchored ? "$" : ""}`);
  return re.test(path) ? body.length : -1;
}

/** Regla más específica gana; empate a favor de Allow (como Google y la RFC 9309). */
export function isAllowedByRules(rules: Rules, pathWithQuery: string): boolean {
  let best = -1;
  let allowed = true;
  for (const p of rules.disallow) {
    const n = matches(p, pathWithQuery);
    if (n > best) {
      best = n;
      allowed = false;
    }
  }
  for (const p of rules.allow) {
    const n = matches(p, pathWithQuery);
    if (n >= best && n >= 0) {
      best = n;
      allowed = true;
    }
  }
  return allowed;
}

const TTL = 24 * 3600 * 1000;
const cache = new Map<string, { rules: Rules; at: number }>();

export class RobotsDisallowedError extends Error {
  constructor(readonly url: string) {
    super(`robots.txt no permite leer ${url}`);
    this.name = "RobotsDisallowedError";
  }
}

/** Verifica robots.txt (cacheado 24 h por origen). Si no existe o falla, se permite. */
export async function assertRobotsAllowed(http: HttpClient, url: string, now = Date.now()): Promise<void> {
  const u = new URL(url);
  let entry = cache.get(u.origin);
  if (!entry || now - entry.at > TTL) {
    let rules: Rules = { allow: [], disallow: [] };
    try {
      const res = await http.request(`${u.origin}/robots.txt`, { maxBytes: 512 * 1024, allowStatus: [401, 403, 404, 410], headers: { accept: "text/plain" } });
      if (res.status >= 200 && res.status < 300) rules = parseRobots(res.body.toString("utf8"));
    } catch {
      // Sin robots.txt accesible: se asume permitido (RFC 9309 trata 4xx como sin restricciones).
    }
    entry = { rules, at: now };
    cache.set(u.origin, entry);
  }
  if (!isAllowedByRules(entry.rules, u.pathname + u.search)) throw new RobotsDisallowedError(url);
}

export function clearRobotsCache() {
  cache.clear();
}
