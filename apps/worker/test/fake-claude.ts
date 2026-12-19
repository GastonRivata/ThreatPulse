import { createServer, type IncomingMessage, type Server } from "node:http";

/**
 * Servidor que imita POST /v1/messages de la API de Claude, para probar el camino real del SDK
 * sin clave ni red. `reply` decide la respuesta a cada pedido.
 */
export interface FakeClaude {
  url: string;
  requests: { headers: IncomingMessage["headers"]; body: Record<string, unknown> }[];
  close: () => Promise<void>;
}

export type FakeReply = { text: string; stop_reason?: string; model?: string } | { status: number; error: string };

export async function startFakeClaude(reply: (body: Record<string, unknown>) => FakeReply): Promise<FakeClaude> {
  const requests: FakeClaude["requests"] = [];
  const server: Server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw || "{}") as Record<string, unknown>;
      requests.push({ headers: req.headers, body });
      const r = reply(body);
      if ("status" in r) {
        res.writeHead(r.status, { "content-type": "application/json" }).end(JSON.stringify({ type: "error", error: { type: r.error, message: r.error } }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          id: `msg_${requests.length}`, type: "message", role: "assistant", model: r.model ?? String(body.model),
          content: [{ type: "text", text: r.text }], stop_reason: r.stop_reason ?? "end_turn", stop_sequence: null,
          usage: { input_tokens: 100, output_tokens: 50 },
        }),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return {
    url: `http://127.0.0.1:${(server.address() as { port: number }).port}`,
    requests,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

export const goodOutput = (summary = "Una falla crítica en pyfixture-web permite ejecutar código a distancia; se explota activamente.") =>
  JSON.stringify({
    resumen: summary,
    pasos: [
      { tipo: "upgrade", texto: "Actualizá pyfixture-web a 2.4.1 o posterior." },
      { tipo: "verify", texto: "Revisá si usás una versión entre 2.0.0 y 2.4.0." },
    ],
  });
