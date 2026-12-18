import { createHash } from "node:crypto";
import { defang } from "@threatpulse/core";
import type { ThreatDetail } from "@/lib/threat-detail";
import { rangesText } from "@/lib/ranges";

export const EXPORT_FORMATS = ["json", "md", "csv", "stix"] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);
export const productLabel = (a: { packageName: string | null; vendor: string | null; product: string | null; cpe: string | null }) =>
  a.packageName ?? ([a.vendor, a.product].filter(Boolean).join(" ") || a.cpe || "");
const mainId = (t: ThreatDetail) => (t.identifiers.find((i) => i.scheme === "CVE") ?? t.identifiers[0])?.value ?? t.slug;

/** JSON: datos normalizados. Los IoCs van sin desactivar (formato para herramientas). */
export function toJson(t: ThreatDetail, siteUrl: string): string {
  return JSON.stringify(
    {
      id: mainId(t),
      url: `${siteUrl}/amenaza/${t.slug}`,
      identifiers: t.identifiers,
      type: t.type,
      title: t.title,
      description: t.summaryTechnical,
      severity: t.severity,
      cvss31: t.cvss31Score != null ? { score: t.cvss31Score, vector: t.cvss31Vector } : null,
      cvss40: t.cvss40Score != null ? { score: t.cvss40Score, vector: t.cvss40Vector } : null,
      epss: t.epssScore != null ? { score: t.epssScore, percentile: t.epssPercentile, date: iso(t.epssDate)?.slice(0, 10) } : null,
      kev: t.isKev ? { dateAdded: iso(t.kevAddedAt)?.slice(0, 10), dueDate: iso(t.kevDueDate)?.slice(0, 10), ransomware: t.kevRansomware, requiredAction: t.kevRequiredAction } : null,
      publicExploit: t.hasPublicExploit,
      patchAvailable: t.hasPatch,
      priority: { band: t.priorityBand, score: t.priorityScore, explain: t.priorityExplain },
      confidence: { label: t.confidenceLabel, score: t.confidenceScore, explain: t.confidenceExplain },
      published: iso(t.publishedAt),
      modified: iso(t.modifiedAt),
      firstSeen: iso(t.firstSeenAt),
      cwes: t.cwes.map((c) => c.cwe.id),
      attack: t.techniques.map((x) => x.technique.id),
      affected: t.affected.map((a) => ({ ...a, ranges: a.ranges ?? [] })),
      remediations: t.remediations,
      references: t.references,
      iocs: t.iocs.map((i) => ({ ...i, firstSeen: iso(i.firstSeen), lastSeen: iso(i.lastSeen) })),
      sources: t.reports.map((r) => ({ source: r.sourceId, externalId: r.externalId, url: r.url, published: iso(r.publishedAt), fetched: iso(r.fetchedAt) })),
    },
    null,
    2,
  );
}

const mdEscape = (s: string) => s.replace(/([\\`*_{}[\]()#+!|<>])/g, "\\$1").replace(/\r?\n/g, " ");

/** Markdown para tickets o informes. Los IoCs van desactivados. */
export function toMarkdown(t: ThreatDetail, siteUrl: string): string {
  const lines: string[] = [];
  lines.push(`# ${mdEscape(mainId(t))}: ${mdEscape(t.title)}`, "");
  lines.push(`- Severidad: ${t.severity}${t.cvss31Score != null ? ` (CVSS 3.1 ${t.cvss31Score})` : t.cvss40Score != null ? ` (CVSS 4.0 ${t.cvss40Score})` : ""}`);
  lines.push(`- Prioridad: ${t.priorityBand} (${t.priorityScore}/100)`);
  lines.push(`- Confianza: ${t.confidenceLabel} (${t.confidenceScore}/100)`);
  if (t.epssScore != null) lines.push(`- EPSS: ${(t.epssScore * 100).toFixed(2)} % (percentil ${((t.epssPercentile ?? 0) * 100).toFixed(1)})`);
  lines.push(`- CISA KEV: ${t.isKev ? `sí, desde ${iso(t.kevAddedAt)?.slice(0, 10)}` : "no"}`);
  lines.push(`- Ficha: ${siteUrl}/amenaza/${t.slug}`, "");
  if (t.summaryTechnical) lines.push("## Descripción", "", mdEscape(t.summaryTechnical), "");
  if (t.remediations.length) {
    lines.push("## Qué hacer ahora", "");
    for (const r of t.remediations) lines.push(`- ${mdEscape(r.text)}`);
    lines.push("");
  }
  if (t.affected.length) {
    lines.push("## Qué afecta", "", "| Producto | Ecosistema | Versiones afectadas | Corregida en |", "| --- | --- | --- | --- |");
    for (const a of t.affected.slice(0, 200)) {
      lines.push(`| ${mdEscape(productLabel(a))} | ${mdEscape(a.ecosystem ?? "—")} | ${mdEscape(rangesText(a.ranges))} | ${mdEscape(a.fixedVersions.join(", ") || "—")} |`);
    }
    lines.push("");
  }
  if (t.iocs.length) {
    lines.push("## IoCs (desactivados)", "");
    for (const i of t.iocs) lines.push(`- ${i.type}: \`${defang(i.value, i.type).replace(/`/g, "")}\``);
    lines.push("");
  }
  if (t.references.length) {
    lines.push("## Referencias", "");
    for (const r of t.references) lines.push(`- ${r.kind}: <${r.url.replace(/[<>\s]/g, "")}>`);
    lines.push("");
  }
  lines.push("## Fuentes", "");
  for (const r of t.reports) lines.push(`- ${mdEscape(r.source.name)}: ${mdEscape(r.externalId)}${r.url ? ` <${r.url.replace(/[<>\s]/g, "")}>` : ""}`);
  return lines.join("\n") + "\n";
}

/** Celda CSV: comillas y protección contra inyección de fórmulas en planillas. */
export function csvCell(v: unknown): string {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** CSV: una fila por producto afectado y por IoC (desactivado). */
export function toCsv(t: ThreatDetail): string {
  const header = ["threat_id", "title", "severity", "cvss", "epss", "kev", "priority", "confidence", "item_type", "item_value", "ecosystem", "affected_versions", "fixed_versions", "source"];
  const base = [mainId(t), t.title, t.severity, t.cvss31Score ?? t.cvss40Score ?? "", t.epssScore ?? "", t.isKev ? "yes" : "no", `${t.priorityBand} ${t.priorityScore}`, `${t.confidenceLabel} ${t.confidenceScore}`];
  const rows: unknown[][] = [];
  for (const a of t.affected) {
    rows.push([...base, a.packageName ? "package" : "product", productLabel(a), a.ecosystem ?? "", rangesText(a.ranges), a.fixedVersions.join(" "), a.sourceId]);
  }
  for (const i of t.iocs) rows.push([...base, `ioc:${i.type}`, defang(i.value, i.type), "", "", "", i.sourceId]);
  if (!rows.length) rows.push([...base, "", "", "", "", "", ""]);
  return [header, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** UUID v5 (determinístico) para que los ids STIX no cambien entre exportaciones. */
export function uuidv5(name: string, namespace = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"): string {
  const ns = Buffer.from(namespace.replace(/-/g, ""), "hex");
  const h = createHash("sha1").update(Buffer.concat([ns, Buffer.from(name, "utf8")])).digest();
  h[6] = (h[6]! & 0x0f) | 0x50;
  h[8] = (h[8]! & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString("hex");
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`;
}

const stixString = (s: string) => s.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
const PATTERN: Record<string, (v: string) => string> = {
  ipv4: (v) => `[ipv4-addr:value = '${stixString(v)}']`,
  ipv6: (v) => `[ipv6-addr:value = '${stixString(v)}']`,
  domain: (v) => `[domain-name:value = '${stixString(v)}']`,
  url: (v) => `[url:value = '${stixString(v)}']`,
  email: (v) => `[email-addr:value = '${stixString(v)}']`,
  md5: (v) => `[file:hashes.MD5 = '${stixString(v)}']`,
  sha1: (v) => `[file:hashes.'SHA-1' = '${stixString(v)}']`,
  sha256: (v) => `[file:hashes.'SHA-256' = '${stixString(v)}']`,
};

/** STIX 2.1: bundle con la vulnerabilidad, un indicador por IoC y sus relaciones. */
export function toStix(t: ThreatDetail, siteUrl: string, now = new Date()): string {
  const ts = now.toISOString();
  const created = (t.firstSeenAt ?? now).toISOString();
  const modified = (t.updatedAt ?? now).toISOString();
  const identity = { type: "identity", spec_version: "2.1", id: `identity--${uuidv5("threatpulse")}`, created: "2026-01-01T00:00:00.000Z", modified: "2026-01-01T00:00:00.000Z", name: "ThreatPulse", identity_class: "system" };
  const isVuln = t.type === "vulnerability" || t.identifiers.some((i) => i.scheme === "CVE");
  const mainObj = isVuln
    ? {
        type: "vulnerability", spec_version: "2.1", id: `vulnerability--${uuidv5(`threat:${t.id}`)}`, created, modified, created_by_ref: identity.id,
        name: mainId(t), description: t.summaryTechnical ?? t.title,
        external_references: [
          ...t.identifiers.filter((i) => i.scheme === "CVE").map((i) => ({ source_name: "cve", external_id: i.value })),
          ...t.cwes.map((c) => ({ source_name: "cwe", external_id: c.cwe.id })),
          { source_name: "ThreatPulse", url: `${siteUrl}/amenaza/${t.slug}` },
        ],
        confidence: t.confidenceScore,
      }
    : {
        type: "malware", spec_version: "2.1", id: `malware--${uuidv5(`threat:${t.id}`)}`, created, modified, created_by_ref: identity.id,
        name: t.title, is_family: false, description: t.summaryTechnical ?? undefined, confidence: t.confidenceScore,
        external_references: [{ source_name: "ThreatPulse", url: `${siteUrl}/amenaza/${t.slug}` }],
      };
  const objects: Record<string, unknown>[] = [identity, mainObj];
  for (const i of t.iocs) {
    const pattern = PATTERN[i.type]?.(i.value);
    if (!pattern) continue;
    const ind = {
      type: "indicator", spec_version: "2.1", id: `indicator--${uuidv5(`ioc:${i.type}:${i.value}`)}`, created: ts, modified: ts, created_by_ref: identity.id,
      name: `${i.type}: ${defang(i.value, i.type)}`, pattern, pattern_type: "stix", valid_from: (i.firstSeen ?? t.firstSeenAt ?? now).toISOString(),
      indicator_types: ["malicious-activity"], ...(i.confidence != null ? { confidence: i.confidence } : {}),
    };
    objects.push(ind, {
      type: "relationship", spec_version: "2.1", id: `relationship--${uuidv5(`rel:${ind.id}:${mainObj.id}`)}`, created: ts, modified: ts,
      relationship_type: isVuln ? "related-to" : "indicates", source_ref: ind.id, target_ref: mainObj.id,
    });
  }
  return JSON.stringify({ type: "bundle", id: `bundle--${uuidv5(`bundle:${t.id}:${ts}`)}`, objects }, null, 2);
}
