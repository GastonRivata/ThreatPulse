import { useTranslations } from "next-intl";
import type { ExplainStep } from "@/lib/explain";

/** Desglose de un puntaje. Usa <details>: funciona sin JavaScript y con teclado. */
export function ScoreExplain({ summary, steps, total }: { summary: string; steps: ExplainStep[]; total: number }) {
  const t = useTranslations("rules");
  return (
    <details className="group text-sm">
      <summary className="cursor-pointer select-none text-blue-700 underline decoration-dotted underline-offset-2 dark:text-blue-300">{summary}</summary>
      <table className="mt-2 w-full max-w-lg text-left">
        <tbody>
          {steps.map((s, i) => (
            <tr key={i} className="border-b border-zinc-100 align-top dark:border-zinc-800">
              <td className="py-1 pr-3">
                {t.has(s.rule) ? t(s.rule) : s.rule}
                {s.evidence && <span className="block text-xs text-zinc-600 dark:text-zinc-400">{s.evidence}</span>}
              </td>
              <td className="whitespace-nowrap py-1 text-right tabular-nums">{s.delta > 0 ? "+" : ""}{Math.round(s.delta * 10) / 10}</td>
            </tr>
          ))}
          <tr className="font-semibold">
            <td className="py-1 pr-3">=</td>
            <td className="py-1 text-right tabular-nums">{total}</td>
          </tr>
        </tbody>
      </table>
    </details>
  );
}
