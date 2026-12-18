import { es } from "@/messages/es";

const SEV: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-amber-300 text-zinc-900",
  low: "bg-sky-200 text-zinc-900",
  none: "bg-zinc-200 text-zinc-900",
  unknown: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
};

export function SeverityBadge({ severity, score }: { severity: string; score?: number | null }) {
  const label = es.severity[severity as keyof typeof es.severity] ?? severity;
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ${SEV[severity] ?? SEV.unknown}`}>
      {label}
      {score != null ? ` ${score.toFixed(1)}` : ""}
    </span>
  );
}

const CONF: Record<string, string> = {
  confirmed: "border-emerald-600 text-emerald-700 dark:text-emerald-400",
  probable: "border-amber-500 text-amber-700 dark:text-amber-400",
  unconfirmed: "border-zinc-400 text-zinc-600 dark:text-zinc-400",
};

export function ConfidenceBadge({ label, score, explain }: { label: string; score: number; explain?: string }) {
  return (
    <span title={explain} className={`inline-flex items-center rounded border px-1.5 py-0.5 text-xs ${CONF[label] ?? CONF.unconfirmed}`}>
      {es.confidence[label as keyof typeof es.confidence] ?? label} · {score}
    </span>
  );
}

export function PriorityBadge({ band, score }: { band: string; score: number }) {
  const cls = band === "P1" ? "bg-red-700 text-white" : band === "P2" ? "bg-orange-600 text-white" : band === "P3" ? "bg-amber-200 text-zinc-900" : "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300";
  return <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-semibold ${cls}`}>{band} · {score}</span>;
}
