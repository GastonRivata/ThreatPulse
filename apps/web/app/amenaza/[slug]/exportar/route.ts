import { NextResponse, type NextRequest } from "next/server";
import { EXPORT_FORMATS, toCsv, toJson, toMarkdown, toStix, type ExportFormat } from "@/lib/export";
import { siteUrl } from "@/lib/site";
import { getThreat } from "@/lib/threat-detail";

const TYPES: Record<ExportFormat, [string, string]> = {
  json: ["application/json; charset=utf-8", "json"],
  md: ["text/markdown; charset=utf-8", "md"],
  csv: ["text/csv; charset=utf-8", "csv"],
  stix: ["application/stix+json; version=2.1; charset=utf-8", "stix.json"],
};

export async function GET(request: NextRequest, { params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const format = request.nextUrl.searchParams.get("formato") ?? "json";
  if (!(EXPORT_FORMATS as readonly string[]).includes(format)) return NextResponse.json({ error: "formato inválido" }, { status: 400 });
  const { threat, redirectTo } = await getThreat(slug.slice(0, 200));
  if (redirectTo) return NextResponse.redirect(new URL(`/amenaza/${redirectTo}/exportar?formato=${format}`, request.url), 308);
  if (!threat) return NextResponse.json({ error: "no encontrada" }, { status: 404 });

  const base = siteUrl(request);
  const f = format as ExportFormat;
  const body = f === "json" ? toJson(threat, base) : f === "md" ? toMarkdown(threat, base) : f === "csv" ? toCsv(threat) : toStix(threat, base);
  const [type, ext] = TYPES[f];
  return new NextResponse(body, {
    headers: {
      "Content-Type": type,
      "Content-Disposition": `attachment; filename="threatpulse-${threat.slug.replace(/[^a-z0-9._-]/gi, "_")}.${ext}"`,
      "Cache-Control": "private, max-age=60",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    },
  });
}
