"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import type { LiveEvent, LiveThreat } from "@/lib/live-types";
import { PriorityBadge, SeverityBadge, Tag } from "@/components/badges";

type Status = "connecting" | "live" | "offline";

/**
 * Eventos en vivo. Según data-live-mode del <body>:
 * - "sse": conexión SSE a /api/eventos; el navegador reconecta solo y manda Last-Event-ID.
 * - "poll": consulta /api/eventos?after=<id> cada data-live-poll segundos, solo con la pestaña visible.
 */
function useLiveEvents(onEvent: (e: LiveEvent) => void): Status {
  const [status, setStatus] = useState<Status>("connecting");
  const handler = useRef(onEvent);
  handler.current = onEvent;

  useEffect(() => {
    const seen = new Set<string>();
    const deliver = (e: LiveEvent) => {
      if (seen.has(e.id)) return;
      seen.add(e.id);
      handler.current(e);
    };
    if (document.body.dataset.liveMode === "poll") return startPolling(deliver, setStatus, Number(document.body.dataset.livePoll) || 120);
    if (typeof EventSource === "undefined") {
      setStatus("offline");
      return;
    }
    const es = new EventSource("/api/eventos");
    const receive = (msg: MessageEvent<string>) => {
      try {
        deliver(JSON.parse(msg.data) as LiveEvent);
      } catch {
        /* mensaje inválido: se ignora */
      }
    };
    es.addEventListener("threat", receive as EventListener);
    es.addEventListener("source", receive as EventListener);
    es.onopen = () => setStatus("live");
    es.onerror = () => setStatus(es.readyState === EventSource.CLOSED ? "offline" : "connecting");
    return () => es.close();
  }, []);

  return status;
}

function startPolling(deliver: (e: LiveEvent) => void, setStatus: (s: Status) => void, everyS: number): () => void {
  let lastId = "";
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  let inFlight = false;
  const schedule = () => {
    if (timer) clearTimeout(timer);
    timer = stopped || document.visibilityState !== "visible" ? null : setTimeout(tick, everyS * 1000);
  };
  const tick = async () => {
    if (inFlight || stopped) return;
    inFlight = true;
    try {
      const res = await fetch(`/api/eventos?after=${encodeURIComponent(lastId)}`, { cache: "no-store" });
      if (!res.ok) throw new Error(String(res.status));
      const body = (await res.json()) as { lastId: string; events: LiveEvent[] };
      if (lastId !== "") for (const e of body.events) if (e.kind === "threat" || e.kind === "source") deliver(e);
      lastId = body.lastId;
      setStatus("live");
    } catch {
      setStatus("offline");
    } finally {
      inFlight = false;
      schedule();
    }
  };
  // Al volver a la pestaña consulta enseguida; oculta, no consulta.
  const onVisibility = () => (document.visibilityState === "visible" ? void tick() : schedule());
  document.addEventListener("visibilitychange", onVisibility);
  void tick();
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    document.removeEventListener("visibilitychange", onVisibility);
  };
}

export function LiveStatus({ status }: { status: Status }) {
  const t = useTranslations("live");
  const dot = status === "live" ? "bg-emerald-600" : status === "connecting" ? "bg-amber-500" : "bg-zinc-400";
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-400" data-testid="live-status" data-status={status}>
      <span className={`h-2 w-2 rounded-full ${dot}`} aria-hidden />
      {t(`status.${status}`)}
    </span>
  );
}

/** Aviso en el listado: "Hay N amenazas nuevas". No reordena la tabla mientras se lee; se actualiza al pedirlo. */
export function NewThreatsBanner() {
  const t = useTranslations("live");
  const router = useRouter();
  const [count, setCount] = useState(0);
  const status = useLiveEvents((e) => {
    if (e.kind === "threat") setCount((c) => c + 1);
  });

  return (
    <div className="flex flex-wrap items-center gap-3">
      <LiveStatus status={status} />
      <div aria-live="polite" className="contents">
        {count > 0 && (
          <button
            type="button"
            data-testid="new-threats"
            onClick={() => {
              setCount(0);
              router.refresh();
            }}
            className="rounded-full bg-sky-700 px-3 py-1 text-xs font-medium text-white hover:bg-sky-800 focus-visible:outline-2 focus-visible:outline-offset-2"
          >
            {t("newCount", { count })}
          </button>
        )}
      </div>
    </div>
  );
}

/** Lista "En vivo" del panel: las amenazas nuevas entran arriba sin recargar. */
export function LiveFeed({ initial }: { initial: LiveThreat[] }) {
  const t = useTranslations();
  const [items, setItems] = useState<(LiveThreat & { fresh?: "new" | "kev" })[]>(initial);
  const status = useLiveEvents((e) => {
    if (e.kind !== "threat") return;
    setItems((prev) => [{ ...e.threat, fresh: e.reason }, ...prev.filter((x) => x.slug !== e.threat.slug)].slice(0, 12));
  });

  return (
    <div className="space-y-2">
      <LiveStatus status={status} />
      <ol className="divide-y divide-zinc-100 dark:divide-zinc-900" aria-live="polite" data-testid="live-feed">
        {items.map((x) => (
          <li key={x.slug} className={`py-2 ${x.fresh ? "bg-sky-50 dark:bg-sky-950/40" : ""}`}>
            <div className="flex flex-wrap items-center gap-1.5">
              {x.fresh && <Tag tone={x.fresh === "kev" ? "red" : "emerald"}>{t(x.fresh === "kev" ? "live.kevBadge" : "live.newBadge")}</Tag>}
              <SeverityBadge severity={x.severity} />
              <PriorityBadge band={x.priorityBand} score={x.priorityScore} />
              {x.type !== "vulnerability" && <Tag>{t(`type.${x.type}`)}</Tag>}
            </div>
            <Link href={`/amenaza/${x.slug}`} className="mt-1 block text-sm font-medium hover:underline">{x.title}</Link>
          </li>
        ))}
        {items.length === 0 && <li className="py-2 text-sm text-zinc-600 dark:text-zinc-400">{t("live.empty")}</li>}
      </ol>
    </div>
  );
}

/** Estado de fuentes: se actualiza cuando termina una corrida (como mucho una vez cada 5 s). */
export function RefreshOnSourceRun() {
  const router = useRouter();
  const last = useRef(0);
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);
  const status = useLiveEvents((e) => {
    if (e.kind !== "source" || pending.current) return;
    const wait = Math.max(0, last.current + 5000 - Date.now());
    pending.current = setTimeout(() => {
      pending.current = null;
      last.current = Date.now();
      router.refresh();
    }, wait);
  });
  useEffect(() => () => {
    if (pending.current) clearTimeout(pending.current);
  }, []);
  return <LiveStatus status={status} />;
}
