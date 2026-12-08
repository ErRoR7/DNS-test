import { existsSync } from "node:fs";
import { extname, join, normalize, resolve } from "node:path";
import { ZodError } from "zod";
import { Actions, type ActionName } from "./actions";
import { initDatabase } from "./db";
import { ensureWorkersRunning, reapStaleJobs } from "./queue/scheduler";
import { subscribeEvents } from "./queue/events";

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? "0.0.0.0";
const CLIENT_DIST = resolve(process.cwd(), "client/dist");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

async function handleAction(db: ReturnType<typeof initDatabase>["db"], name: string, rawArgs: unknown): Promise<Response> {
  if (!(name in Actions)) {
    return jsonResponse({ error: `Unknown action: ${name}` }, 404);
  }
  const action = Actions[name as ActionName];
  try {
    const parsed = action.request.parse(rawArgs ?? {});
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const result = await action.handler(db, parsed as any);
    return jsonResponse(result, 200);
  } catch (err) {
    if (err instanceof ZodError) {
      return jsonResponse({ error: "Invalid request arguments", issues: err.issues }, 400);
    }
    const message = err instanceof Error ? err.message : String(err);
    return jsonResponse({ error: message }, 400);
  }
}

function serveStatic(pathname: string): Response {
  const safePath = normalize(pathname).replace(/^(\.\.(\/|\\|$))+/, "");
  const distFile = join(CLIENT_DIST, safePath === "/" ? "index.html" : safePath);
  if (distFile.startsWith(CLIENT_DIST) && existsSync(distFile)) {
    const ext = extname(distFile);
    return new Response(Bun.file(distFile), {
      headers: {
        "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
        ...(safePath.startsWith("/assets/") ? { "cache-control": "public, max-age=31536000, immutable" } : {}),
      },
    });
  }

  // Serve root data.json if requested directly
  if (pathname === "/data.json") {
    const rootData = resolve(process.cwd(), "data.json");
    if (existsSync(rootData)) {
      return new Response(Bun.file(rootData), { headers: { "content-type": "application/json; charset=utf-8" } });
    }
  }

  // SPA fallback to client/dist/index.html
  const indexHtml = join(CLIENT_DIST, "index.html");
  if (existsSync(indexHtml)) {
    return new Response(Bun.file(indexHtml), { headers: { "content-type": "text/html; charset=utf-8" } });
  }

  return new Response("Client bundle not built yet. Run `bun run build:client`.", { status: 503 });
}

export function startServer() {
  const { db } = initDatabase();

  // Reap any stale jobs left over from a previous crash and resume queued work
  void reapStaleJobs(db).then(() => ensureWorkersRunning(db));

  const server = Bun.serve({
    hostname: HOST,
    port: PORT,
    idleTimeout: 120,
    async fetch(req) {
      const url = new URL(req.url);

      if (url.pathname === "/api/health" && req.method === "GET") {
        return jsonResponse({ ok: true, time: new Date().toISOString() });
      }

      if (url.pathname === "/api/events" && req.method === "GET") {
        const encoder = new TextEncoder();
        let cleanup: (() => void) | undefined;
        const stream = new ReadableStream({
          start(controller) {
            const send = (data: unknown) => {
              try {
                controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`));
              } catch {
                cleanup?.();
              }
            };
            send({ type: "connected", ts: Date.now() });
            const unsub = subscribeEvents((evt) => send(evt));
            const ping = setInterval(() => {
              try {
                controller.enqueue(encoder.encode(": keepalive\n\n"));
              } catch {
                cleanup?.();
              }
            }, 25_000);
            cleanup = () => {
              clearInterval(ping);
              unsub();
            };
            req.signal.addEventListener("abort", () => {
              cleanup?.();
              try {
                controller.close();
              } catch { /* ignore */ }
            });
          },
          cancel() {
            cleanup?.();
          },
        });
        return new Response(stream, {
          headers: {
            "content-type": "text/event-stream",
            "cache-control": "no-cache",
            connection: "keep-alive",
          },
        });
      }

      if (url.pathname.startsWith("/api/actions/") && req.method === "POST") {
        const name = url.pathname.slice("/api/actions/".length);
        let body: unknown = {};
        try {
          const text = await req.text();
          if (text.trim().length > 0) body = JSON.parse(text);
        } catch {
          return jsonResponse({ error: "Invalid JSON body" }, 400);
        }
        return handleAction(db, name, body);
      }

      // Backwards-compatible RPC endpoint: POST /actions with { action, args }
      if (url.pathname === "/actions" && req.method === "POST") {
        let body: { action?: string; args?: unknown };
        try {
          body = (await req.json()) as { action?: string; args?: unknown };
        } catch {
          return jsonResponse({ error: "Invalid JSON body" }, 400);
        }
        if (typeof body.action !== "string") {
          return jsonResponse({ error: "Missing action name" }, 400);
        }
        return handleAction(db, body.action, body.args);
      }

      if (req.method === "GET" || req.method === "HEAD") {
        return serveStatic(url.pathname);
      }

      return jsonResponse({ error: "Method not allowed" }, 405);
    },
  });

  console.log(`[dns-testing-tool] listening on http://${server.hostname}:${server.port}`);
  return server;
}

if (import.meta.main) {
  startServer();
}
