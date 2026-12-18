import Link from "next/link";

export interface BarItem {
  key: string;
  label: string;
  count: number;
  /** Listado filtrado que muestra esas amenazas. */
  href?: string;
}

/**
 * Barras horizontales de una sola serie (cantidades). Cada fila es también un enlace al listado
 * filtrado, con su nombre y número en texto: sirve como tabla accesible y no depende del color.
 */
export function BarList({ items, caption, countLabel, format }: { items: BarItem[]; caption: string; countLabel: (n: number) => string; format: (n: number) => string }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <figure className="space-y-2">
      <figcaption className="text-sm font-medium">{caption}</figcaption>
      <ul className="space-y-1.5">
        {items.map((i) => {
          const pct = Math.max(1.5, (i.count / max) * 100);
          const text = `${i.label}: ${countLabel(i.count)}`;
          const row = (
            <span className="grid grid-cols-[minmax(6rem,9rem)_1fr] items-center gap-3 rounded px-1 py-0.5 hover:bg-zinc-100 dark:hover:bg-zinc-900">
              <span className="truncate text-sm text-zinc-700 dark:text-zinc-300">{i.label}</span>
              <span className="flex items-center gap-2">
                {/* El ancho va por atributo SVG (sin estilos en línea, que la CSP bloquea).
                    Extremo redondeado de 4px y base recta: el segundo rect tapa el redondeo de la base. */}
                <svg className="h-3.5 min-w-0 flex-1 overflow-visible" width="100%" height="14" aria-hidden>
                  <rect className="viz-bar" x="0" y="0" width={`${pct.toFixed(2)}%`} height="14" rx="4" />
                  <rect className="viz-bar" x="0" y="0" width="4" height="14" />
                </svg>
                <span className="w-14 shrink-0 text-right text-sm tabular-nums text-zinc-900 dark:text-zinc-100">{format(i.count)}</span>
              </span>
            </span>
          );
          return (
            <li key={i.key} title={text}>
              {i.href ? <Link href={i.href} aria-label={text} className="block">{row}</Link> : <span aria-label={text} className="block">{row}</span>}
            </li>
          );
        })}
      </ul>
    </figure>
  );
}
