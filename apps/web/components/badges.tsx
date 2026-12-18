import { useTranslations } from "next-intl";

const SEV: Record<string, string> = {
  critical: "bg-red-700 text-white",
  high: "bg-orange-600 text-white",
  medium: "bg-amber-300 text-zinc-900",
  low: "bg-sky-200 text-zinc-900",
  none: "bg-zinc-200 text-zinc-900",
  unknown: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
};

export function SeverityBadge({ severity, score }: { severity: string; score?: number | null }) {
  const t = useTranslations("severity");
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ${SEV[severity] ?? SEV.unknown}`}>
      {t.has(severity) ? t(severity) : severity}
      {score != null ? ` ${score.toFixed(1)}` : ""}
    </span>
  );
}

const CONF: Record<string, string> = {
  confirmed: "border-emerald-600 text-emerald-800 dark:text-emerald-300",
  probable: "border-amber-500 text-amber-800 dark:text-amber-300",
  unconfirmed: "border-zinc-400 text-zinc-700 dark:text-zinc-300",
};

export function ConfidenceBadge({ label, score }: { label: string; score: number }) {
  const t = useTranslations("confidence");
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 text-xs ${CONF[label] ?? CONF.unconfirmed}`}>
      {t.has(label) ? t(label) : label} · {score}
    </span>
  );
}

export function PriorityBadge({ band, score }: { band: string; score: number }) {
  const cls =
    band === "P1" ? "bg-red-800 text-white" : band === "P2" ? "bg-orange-700 text-white" : band === "P3" ? "bg-amber-200 text-zinc-900" : "bg-zinc-200 text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200";
  return <span className={`inline-flex whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-semibold ${cls}`}>{band} · {score}</span>;
}

export function Tag({ children, tone = "zinc", title }: { children: React.ReactNode; tone?: "red" | "purple" | "zinc" | "emerald"; title?: string }) {
  const tones = {
    red: "bg-red-100 text-red-900 dark:bg-red-950 dark:text-red-200",
    purple: "bg-purple-100 text-purple-900 dark:bg-purple-950 dark:text-purple-200",
    emerald: "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200",
    zinc: "bg-zinc-100 text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200",
  };
  return <span title={title} className={`inline-block max-w-[18rem] truncate whitespace-nowrap rounded px-1.5 py-0.5 align-top text-xs ${tones[tone]}`}>{children}</span>;
}
