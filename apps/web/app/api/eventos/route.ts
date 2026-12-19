import { apiError, apiJson, apiLimit } from "@/lib/api";
import { liveMode } from "@/lib/live-mode";
import { clientCount, eventsSince, latestEventId, MAX_CLIENTS, subscribe, type LiveEvent } from "@/lib/live";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const HEARTBEAT_MS = 25_000;
/** Cada conexión se cierra a la hora; el navegador se reconecta solo con Last-Event-ID. */
const MAX_LIFETIME_MS = 60 * 60_000;

const frame = (e: LiveEvent) => `id: ${e.id}\nevent: ${e.kind}\ndata: ${JSON.stringify(e)}\n\n`;

/** Server-Sent Events: amenazas nuevas, agregadas a KEV y corridas de fuentes. */
export async function GET(request: Request) {
  if (new URL(request.url).searchParams.has("after")) return pollEvents(request);
  // En modo consulta (serverless) no se abren conexiones largas.
  if (liveMode() === "poll") return apiError(404, "not_found", "Usá /api/eventos?after=<id>.");
  if (clientCount() >= MAX_CLIENTS) {
    return new Response("Demasiadas conexiones en vivo, probá en un rato.", { status: 503, headers: { "retry-after": "30", "content-type": "text/plain; charset=utf-8" } });
  }
  const lastHeader = request.headers.get("last-event-id") ?? "";
  const lastId = /^\d{1,19}$/.test(lastHeader) ? BigInt(lastHeader) : null;
  const encoder = new TextEncoder();

  let cleanup = () => {};
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      let closed = false;
      const send = (text: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(text));
        } catch {
          cleanup();
        }
      };
      // Primero se suscribe y después se recupera lo perdido, para no saltear nada (puede haber algún repetido; el cliente lo ignora por id).
      const unsubscribe = subscribe((e) => send(frame(e)));
      const heartbeat = setInterval(() => send(`: ping\n\n`), HEARTBEAT_MS);
      const lifetime = setTimeout(() => cleanup(), MAX_LIFETIME_MS);
      cleanup = () => {
        if (closed) return;
        closed = true;
        unsubscribe();
        clearInterval(heartbeat);
        clearTimeout(lifetime);
        try {
          controller.close();
        } catch {
          /* ya cerrado */
        }
      };
      request.signal.addEventListener("abort", () => cleanup());

      send(`retry: 5000\n: conectado\n\n`);
      if (lastId !== null) {
        try {
          for (const e of await eventsSince(lastId)) send(frame(e));
        } catch {
          /* la reconexión sigue sin lo perdido */
        }
      }
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  });
}

/**
 * Modo consulta (?after=<id>): devuelve en JSON los eventos posteriores a ese id y el último id.
 * Con after vacío solo devuelve el último id, para arrancar sin traer historia.
 */
async function pollEvents(request: Request) {
  const { blocked, headers } = await apiLimit(request, "live");
  if (blocked) return blocked;
  const after = new URL(request.url).searchParams.get("after") ?? "";
  if (after !== "" && !/^\d{1,19}$/.test(after)) return apiError(400, "invalid_parameter", "after debe ser un id numérico.", headers);
  if (after === "") return apiJson({ lastId: String(await latestEventId()), events: [] }, headers);
  const events = await eventsSince(BigInt(after), 100);
  return apiJson({ lastId: events.at(-1)?.id ?? after, events }, headers);
}
