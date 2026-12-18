import { firstSentence, normalizeCve, plainTitle, severityFromText, toPlainText, truncate, type AffectedInput, type NormalizedReport, type RemediationKind } from "@threatpulse/core";
import { z } from "zod";

/** CSAF 2.0: solo los campos que usamos, el resto se ignora. */
const note = z.object({ category: z.string(), text: z.string(), title: z.string().optional() }).passthrough();
const productLeaf = z.object({ name: z.string(), product_id: z.string() }).passthrough();
type Branch = { category?: string; name?: string; product?: { name: string; product_id: string }; branches?: Branch[] };
const branch: z.ZodType<Branch> = z.lazy(() =>
  z.object({ category: z.string().optional(), name: z.string().optional(), product: productLeaf.optional(), branches: z.array(branch).optional() }).passthrough(),
) as z.ZodType<Branch>;

const cvssV3 = z.object({ baseScore: z.number(), vectorString: z.string().optional(), baseSeverity: z.string().optional() }).passthrough();
const cvssV4 = z.object({ baseScore: z.number(), vectorString: z.string().optional() }).passthrough();

export const csafSchema = z.object({
  document: z.object({
    category: z.string(),
    title: z.string(),
    publisher: z.object({ name: z.string(), category: z.string().optional() }).passthrough(),
    tracking: z.object({
      id: z.string(),
      initial_release_date: z.string().optional(),
      current_release_date: z.string().optional(),
      status: z.string().optional(),
    }).passthrough(),
    notes: z.array(note).optional(),
    references: z.array(z.object({ url: z.string(), category: z.string().optional() }).passthrough()).optional(),
    aggregate_severity: z.object({ text: z.string() }).passthrough().optional(),
  }).passthrough(),
  product_tree: z.object({
    branches: z.array(branch).optional(),
    full_product_names: z.array(productLeaf).optional(),
    relationships: z.array(z.object({ full_product_name: productLeaf, product_reference: z.string(), relates_to_product_reference: z.string().optional() }).passthrough()).optional(),
  }).passthrough().optional(),
  vulnerabilities: z.array(z.object({
    cve: z.string().optional(),
    title: z.string().optional(),
    cwe: z.object({ id: z.string(), name: z.string().optional() }).passthrough().optional(),
    notes: z.array(note).optional(),
    product_status: z.record(z.string(), z.array(z.string())).optional(),
    scores: z.array(z.object({ cvss_v3: cvssV3.optional(), cvss_v4: cvssV4.optional() }).passthrough()).optional(),
    threats: z.array(z.object({ category: z.string(), details: z.string() }).passthrough()).optional(),
    remediations: z.array(z.object({ category: z.string(), details: z.string(), url: z.string().optional() }).passthrough()).optional(),
    references: z.array(z.object({ url: z.string(), category: z.string().optional() }).passthrough()).optional(),
    release_date: z.string().optional(),
  }).passthrough()).max(2000).optional(),
});
export type CsafDoc = z.infer<typeof csafSchema>;

interface ProductInfo { vendor?: string; product?: string; version?: string; range?: string }

/** Recorre el árbol de productos: product_id → fabricante, producto y versión. */
export function productIndex(doc: CsafDoc): Map<string, ProductInfo> {
  const index = new Map<string, ProductInfo>();
  const walk = (b: Branch, ctx: ProductInfo) => {
    const next = { ...ctx };
    if (b.category === "vendor") next.vendor = b.name;
    if (b.category === "product_name" || b.category === "product_family") next.product = next.product && b.category === "product_name" ? `${next.product} ${b.name}` : b.name;
    if (b.category === "product_version") next.version = b.name;
    if (b.category === "product_version_range") next.range = b.name;
    if (b.category === "service_pack" || b.category === "patch_level") next.version = b.name;
    if (b.product) index.set(b.product.product_id, { ...next, product: next.product ?? b.product.name });
    for (const c of b.branches ?? []) walk(c, next);
  };
  for (const b of doc.product_tree?.branches ?? []) walk(b, {});
  for (const p of doc.product_tree?.full_product_names ?? []) if (!index.has(p.product_id)) index.set(p.product_id, { product: p.name });
  for (const r of doc.product_tree?.relationships ?? []) {
    const base = index.get(r.product_reference);
    if (base) index.set(r.full_product_name.product_id, base);
  }
  return index;
}

/** MSRC publica "16.0.1:Security Update:https://…"; se muestra legible. */
function remediationText(details: string): string {
  const m = /^([\w.\-]+):([^:]+):https?:\/\/\S+$/.exec(details.trim());
  if (m) return `${m[2]!.trim()} ${m[1]}`;
  return toPlainText(details).replace(/\s+/g, " ");
}

const REMEDIATION_KIND: Record<string, RemediationKind> = { vendor_fix: "upgrade", mitigation: "mitigation", workaround: "workaround", no_fix_planned: "mitigation", none_available: "mitigation" };

/** Un reporte por vulnerabilidad del documento. Los avisos sin CVE se identifican por su id de seguimiento. */
export function csafToReports(doc: CsafDoc, opts: { url?: string; idScheme: string } = { idScheme: "CSAF" }): NormalizedReport[] {
  const d = doc.document;
  const index = productIndex(doc);
  const published = d.tracking.initial_release_date ? new Date(d.tracking.initial_release_date) : undefined;
  const modified = d.tracking.current_release_date ? new Date(d.tracking.current_release_date) : undefined;
  const docSummary = toPlainText((d.notes ?? []).find((n) => n.category === "summary" || n.category === "description")?.text);
  const vulns = doc.vulnerabilities?.length ? doc.vulnerabilities : [{}];

  return vulns.map((v): NormalizedReport => {
    const cve = v.cve ? normalizeCve(v.cve) : null;
    const affectedIds = [...(v.product_status?.known_affected ?? []), ...(v.product_status?.first_affected ?? []), ...(v.product_status?.last_affected ?? [])];
    const byProduct = new Map<string, AffectedInput & { _versions: Set<string>; _ranges: Set<string> }>();
    for (const id of affectedIds) {
      const p = index.get(id);
      if (!p?.product) continue;
      const key = `${p.vendor ?? d.publisher.name}|${p.product}`;
      const entry = byProduct.get(key) ?? { vendor: p.vendor ?? d.publisher.name, product: p.product, _versions: new Set(), _ranges: new Set() };
      if (p.version) entry._versions.add(p.version);
      if (p.range) entry._ranges.add(p.range);
      byProduct.set(key, entry);
    }
    // Avisos que solo listan productos corregidos (Red Hat): esos productos son los afectados en versiones anteriores.
    if (!affectedIds.length) {
      for (const id of v.product_status?.fixed ?? []) {
        const p = index.get(id);
        if (!p?.product) continue;
        const key = `${p.vendor ?? d.publisher.name}|${p.product}`;
        const entry = byProduct.get(key) ?? { vendor: p.vendor ?? d.publisher.name, product: p.product, _versions: new Set(), _ranges: new Set() };
        byProduct.set(key, entry);
      }
    }
    const fixedNames = new Set((v.product_status?.fixed ?? []).map((id) => index.get(id)).filter((p): p is ProductInfo => Boolean(p?.version)).map((p) => `${p.product}|${p.version}`));
    const affected: AffectedInput[] = [...byProduct.values()].slice(0, 40).map(({ _versions, _ranges, ...a }) => ({
      ...a,
      versions: [..._versions].slice(0, 50),
      ranges: [..._ranges].slice(0, 10).map((expression) => ({ type: "ECOSYSTEM" as const, expression: expression.replace(/^vers:[a-z]+\//, "") })),
      fixedVersions: [...fixedNames].filter((n) => n.startsWith(`${a.product}|`)).map((n) => n.split("|")[1]!).slice(0, 20),
    }));

    const s3 = v.scores?.find((s) => s.cvss_v3)?.cvss_v3;
    const s4 = v.scores?.find((s) => s.cvss_v4)?.cvss_v4;
    const exploitStatus = v.threats?.find((t) => t.category === "exploit_status")?.details ?? "";
    const exploited = /Exploited:\s*Yes/i.test(exploitStatus);
    const vulnNote = toPlainText((v.notes ?? []).find((n) => n.category === "description" || n.category === "summary")?.text);
    const description = vulnNote || docSummary;
    const remediations = (v.remediations ?? []).slice(0, 10).map((r) => ({
      kind: REMEDIATION_KIND[r.category] ?? "mitigation",
      text: truncate(remediationText(r.details), 400),
      sourceUrl: r.url && /^https:\/\//.test(r.url) ? r.url : undefined,
    }));
    const severityText = v.threats?.find((t) => t.category === "impact" && /^(critical|important|high|moderate|medium|low)$/i.test(t.details))?.details ?? d.aggregate_severity?.text;
    const refs = [...(v.references ?? []), ...(d.references ?? [])]
      .filter((r) => /^https:\/\//.test(r.url))
      .slice(0, 20)
      .map((r) => ({ url: r.url, kind: "advisory" as const }));

    return {
      externalId: cve ? `${d.tracking.id}#${cve}` : d.tracking.id,
      url: opts.url,
      title: plainTitle(v.title && cve ? `${cve}: ${v.title}` : d.title),
      excerpt: description ? firstSentence(description, 300) : undefined,
      description: description ? truncate(description, 5000) : undefined,
      publishedAt: v.release_date ? new Date(v.release_date) : published,
      modifiedAt: modified,
      threatType: "vulnerability",
      identifiers: cve ? [{ scheme: "CVE", value: cve }] : [{ scheme: opts.idScheme, value: d.tracking.id.toUpperCase() }],
      claims: {
        severity: s3 || s4 ? undefined : severityFromText(severityText),
        cvss31: s3?.vectorString?.startsWith("CVSS:3") ? { score: s3.baseScore, vector: s3.vectorString, by: d.publisher.name } : undefined,
        cvss40: s4?.vectorString ? { score: s4.baseScore, vector: s4.vectorString, by: d.publisher.name } : undefined,
        cwes: v.cwe?.id ? [v.cwe.id] : undefined,
        vendorAdvisory: true,
        exploited: exploited || undefined,
        patchAvailable: (v.remediations ?? []).some((r) => r.category === "vendor_fix") || undefined,
        extra: { csafId: d.tracking.id, ...(exploitStatus ? { exploitStatus } : {}) },
      },
      affected,
      remediations,
      references: refs,
    };
  });
}

