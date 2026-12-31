import { existsSync, statSync } from "node:fs";
import { extname, isAbsolute, join, normalize, relative, resolve } from "node:path";
import { ZodError } from "zod";
import { Actions, type ActionName } from "./actions";
import { initDatabase } from "./db";
import { ensureWorkersRunning, reapStaleJobs, requestShutdown, waitForWorkersIdle } from "./queue/scheduler";
import { subscribeEvents } from "./queue/events";
import { ClientError } from "./security/ssrf";
import {
  BodyTooLargeError,
  ConnectionCap,
  GUARDED_ACTIONS,
  MAX_BODY_BYTES,
  RateLimiter,
  checkPostCsrf,
  providedToken,
  readBodyCapped,
  tokenMatches,
  withSecurityHeaders,
} from "./security/httpGuard";

const PORT = Number(process.env.PORT ?? 3000);
// Loopback by default; set HOST=0.0.0.0 (as the Docker image does, behind a
// loopback-published port) only when you mean to expose it — and set
// DNS_TEST_TOKEN then, or anyone who can reach it can run tests/delete runs.
const HOST = process.env.HOST ?? "127.0.0.1";
const API_TOKEN = process.env.DNS_TEST_TOKEN?.trim() || undefined;
const CLIENT_DIST = resolve(process.cwd(), "client/dist");

// Per-IP fixed windows. Guarded (mutating/outbound) actions are stricter;
// read polling (queue status, runs) gets headroom. Health is exempt so the
// Docker healthcheck never trips the limiter.
const actionLimiter = new RateLimiter(180, 60_000);
const guardedLimiter = new RateLimiter(30, 60_000);
const eventsLimiter = new RateLimiter(60, 60_000);
// SSE concurrency: the rate limiter above bounds connection *starts*, this
// bounds streams held open at once (each holds a socket + keepalive timer).
const MAX_SSE_CONNECTIONS = 100;
const MAX_SSE_PER_IP = 5;
const sseCap = new ConnectionCap(MAX_SSE_CONNECTIONS, MAX_SSE_PER_IP);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
};

function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: withSecurityHeaders({
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    }),
  });
}

function rateLimited(retryAfterMs: number): Response {
  return jsonResponse({ error: "Too many requests — slow down." }, 429, {
    "retry-after": String(Math.max(1, Math.ceil(retryAfterMs / 1000))),
  });
}

async function handleAction(
  db: ReturnType<typeof initDatabase>["db"],
  name: string,
  rawArgs: unknown,
): Promise<Response> {
  // hasOwn, not `in`: "__proto__"/"constructor" must not resolve via prototype.
  if (!Object.hasOwn(Actions, name)) {
    return jsonResponse({ error: "Unknown action" }, 404);
  }
  const action = Actions[name as ActionName];
  try {
    const parsed = action.request.parse(rawArgs ?? {});
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const result = await action.handler(db, parsed as any);
    return jsonResponse(result, 200);
  } catch (err) {
    if (err instanceof ZodError) {
      // Strip issue payloads to path+message (no echoed input values).
      const issues = err.issues.map((i) => ({ path: i.path.join("."), message: i.message }));
      return jsonResponse({ error: "Invalid request arguments", issues }, 400);
    }
    if (err instanceof ClientError) {
      return jsonResponse({ error: err.message }, 400);
    }
    // Internal errors: log the detail server-side, return nothing useful.
    console.error(`[api] action ${name} failed:`, err);
    return jsonResponse({ error: "Internal error" }, 500);
  }
}

/** Token + rate-limit gate for one action call. Returns a Response to short-circuit, or null to proceed. */
function guardAction(req: Request, ip: string, name: string): Response | null {
  const general = actionLimiter.check(ip);
  if (!general.allowed) return rateLimited(general.retryAfterMs);
  if (GUARDED_ACTIONS.has(name)) {
    const guarded = guardedLimiter.check(ip);
    if (!guarded.allowed) return rateLimited(guarded.retryAfterMs);
    if (API_TOKEN && !tokenMatches(providedToken(req), API_TOKEN)) {
      return jsonResponse({ error: "Unauthorized — this action requires the DNS_TEST_TOKEN." }, 401);
    }
  }
  return null;
}

const HASHED_ASSET_RE = /^\/assets\/.+-[a-z0-9]{6,}\.(js|css)$/i;

/**
 * Resolves a request pathname to a file strictly inside `distRoot`,
 * portably across POSIX and Windows path separators. Returns null on
 * malformed percent-encoding or path traversal attempts.
 */
export function resolveStaticDistFile(
  distRoot: string,
  pathname: string,
): { filePath: string; posixPath: string } | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) return null;
  const rawSegments = decoded.split(/[\\/]/);
  if (rawSegments.includes("..")) return null;
  const normalized = normalize(decoded);
  const posixPath = normalized.replace(/\\/g, "/");
  const relTarget = posixPath === "/" || posixPath === "" ? "index.html" : posixPath.replace(/^\/+/, "");
  const filePath = resolve(distRoot, relTarget);
  const rel = relative(distRoot, filePath);
  if (rel.startsWith("..") || isAbsolute(rel)) return null;
  return { filePath, posixPath: posixPath.startsWith("/") ? posixPath : `/${posixPath}` };
}

function serveStatic(pathname: string): Response {
  const resolved = resolveStaticDistFile(CLIENT_DIST, pathname);
  if (resolved && existsSync(resolved.filePath) && statSync(resolved.filePath).isFile()) {
    const ext = extname(resolved.filePath);
    const cacheControl = HASHED_ASSET_RE.test(resolved.posixPath)
      ? "public, max-age=31536000, immutable"
      : resolved.posixPath.startsWith("/assets/")
        ? "public, max-age=3600"
        : undefined;
    return new Response(Bun.file(resolved.filePath), {
      headers: withSecurityHeaders({
        "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
        ...(cacheControl ? { "cache-control": cacheControl } : {}),
      }),
    });
  }

  // Serve root data.json if requested directly
  if (pathname === "/data.json") {
    const rootData = resolve(process.cwd(), "data.json");
    if (existsSync(rootData) && statSync(rootData).isFile()) {
      return new Response(Bun.file(rootData), {
        headers: withSecurityHeaders({ "content-type": "application/json; charset=utf-8" }),
      });
    }
  }

  // SPA fallback to client/dist/index.html
  const indexHtml = join(CLIENT_DIST, "index.html");
  if (existsSync(indexHtml)) {
    return new Response(Bun.file(indexHtml), {
      headers: withSecurityHeaders({ "content-type": "text/html; charset=utf-8" }),
    });
  }

  return new Response("Client bundle not built yet. Run `bun run build:client`.", {
    status: 503,
    headers: withSecurityHeaders({ "content-type": "text/plain; charset=utf-8" }),
  });
}

export function startServer() {
  const { db, sqlite } = initDatabase();

  if (!API_TOKEN) {
    console.warn(
      "[dns-testing-tool] WARNING: DNS_TEST_TOKEN is not set — mutating/action endpoints are unauthenticated. " +
        "Set DNS_TEST_TOKEN before exposing this server beyond loopback.",
    );
    if (HOST !== "127.0.0.1" && HOST !== "localhost" && HOST !== "::1") {
      console.warn(`[dns-testing-tool] WARNING: bound to ${HOST} without a token — anyone who can reach port ${PORT} can run tests and delete runs.`);
    }
  }

  // Reap any stale jobs left over from a previous crash and resume queued work
  void reapStaleJobs(db).then(() => ensureWorkersRunning(db));

  const server = Bun.serve({
    hostname: HOST,
    port: PORT,
    idleTimeout: 120,
    async fetch(req, srv) {
      const url = new URL(req.url);
      const ip = srv.requestIP(req)?.address ?? "unknown";

      if (url.pathname === "/api/health" && req.method === "GET") {
        return jsonResponse({ ok: true, time: new Date().toISOString() });
      }

      if (url.pathname === "/api/events" && req.method === "GET") {
        const decision = eventsLimiter.check(ip);
        if (!decision.allowed) return rateLimited(decision.retryAfterMs);
        const slot = sseCap.tryAcquire(ip);
        if (!slot.allowed) {
          return slot.scope === "per-key"
            ? jsonResponse(
                { error: `Too many event streams from this address (max ${MAX_SSE_PER_IP}).` },
                429,
                { "retry-after": "30" },
              )
            : jsonResponse({ error: "Too many event streams — try again shortly." }, 503, {
                "retry-after": "30",
              });
        }
        const encoder = new TextEncoder();
        let cleanup: (() => void) | undefined;
        const stream = new ReadableStream({
          start(controller) {
            let cleaned = false;
            const send = (data: unknown) => {
              try {
                controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`));
              } catch {
                cleanup?.();
              }
            };
            const unsub = subscribeEvents((evt) => send(evt));
            const ping = setInterval(() => {
              try {
                controller.enqueue(encoder.encode(": keepalive\n\n"));
              } catch {
                cleanup?.();
              }
            }, 25_000);
            cleanup = () => {
              if (cleaned) return;
              cleaned = true;
              clearInterval(ping);
              unsub();
              slot.release();
            };
            send({ type: "connected", ts: Date.now() });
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
          headers: withSecurityHeaders({
            "content-type": "text/event-stream",
            "cache-control": "no-cache",
            connection: "keep-alive",
          }),
        });
      }

      if (url.pathname.startsWith("/api/actions/") && req.method === "POST") {
        const csrfErr = checkPostCsrf(req);
        if (csrfErr) return jsonResponse({ error: csrfErr }, 403);
        const name = url.pathname.slice("/api/actions/".length);
        const blocked = guardAction(req, ip, name);
        if (blocked) return blocked;
        let body: unknown = {};
        try {
          const text = await readBodyCapped(req, MAX_BODY_BYTES);
          if (text.trim().length > 0) body = JSON.parse(text);
        } catch (err) {
          if (err instanceof BodyTooLargeError) {
            return jsonResponse({ error: `Request body too large (max ${MAX_BODY_BYTES} bytes).` }, 413);
          }
          return jsonResponse({ error: "Invalid JSON body" }, 400);
        }
        return handleAction(db, name, body);
      }

      // Backwards-compatible RPC endpoint: POST /actions with { action, args }
      if (url.pathname === "/actions" && req.method === "POST") {
        const csrfErr = checkPostCsrf(req);
        if (csrfErr) return jsonResponse({ error: csrfErr }, 403);
        const preLimit = actionLimiter.check(ip);
        if (!preLimit.allowed) return rateLimited(preLimit.retryAfterMs);
        let parsed: unknown;
        try {
          const text = await readBodyCapped(req, MAX_BODY_BYTES);
          parsed = JSON.parse(text);
        } catch (err) {
          if (err instanceof BodyTooLargeError) {
            return jsonResponse({ error: `Request body too large (max ${MAX_BODY_BYTES} bytes).` }, 413);
          }
          return jsonResponse({ error: "Invalid JSON body" }, 400);
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return jsonResponse({ error: "Request body must be a JSON object" }, 400);
        }
        const body = parsed as { action?: unknown; args?: unknown };
        if (typeof body.action !== "string") {
          return jsonResponse({ error: "Missing action name" }, 400);
        }
        if (GUARDED_ACTIONS.has(body.action)) {
          const guarded = guardedLimiter.check(ip);
          if (!guarded.allowed) return rateLimited(guarded.retryAfterMs);
          if (API_TOKEN && !tokenMatches(providedToken(req), API_TOKEN)) {
            return jsonResponse({ error: "Unauthorized — this action requires the DNS_TEST_TOKEN." }, 401);
          }
        }
        return handleAction(db, body.action, body.args);
      }

      if (req.method === "GET" || req.method === "HEAD") {
        return serveStatic(url.pathname);
      }

      return jsonResponse({ error: "Method not allowed" }, 405);
    },
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[dns-testing-tool] received ${signal}, shutting down…`);
    requestShutdown();
    server.stop(true);
    void waitForWorkersIdle(10_000)
      .then((idle) => {
        if (idle) {
          try { sqlite.close(); } catch { /* ignore */ }
        }
      })
      .finally(() => process.exit(0));
  };
  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));

  console.log(`[dns-testing-tool] listening on http://${server.hostname}:${server.port}`);
  return server;
}

if (import.meta.main) {
  startServer();
}
