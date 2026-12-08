// Typed RPC client. Types come straight from `server/src/actions.ts` — no
// codegen. `createActionClient` returns a proxy that POSTs `{action, args}`
// to `./actions` and returns the typed response.
//
// `import type { Actions }` is type-only by design: the client bundle never
// pulls in any server runtime (bun:sqlite, file APIs, etc.). With
// `verbatimModuleSyntax: true`, dropping `type` is a compile error.

import type { Actions } from "../../server/src/actions";
import { createActionClient, SpaceActionError } from "@hatch/space-sdk/client";

const liveApi = createActionClient<typeof Actions>();

// ---------------------------------------------------------------------------
// Static-host fallback
//
// On a static host (e.g. GitHub Pages) there is no server, so POSTs to
// `./actions` fail at the transport level (network error, or a 404/405/501
// error page). When — and only when — a call fails that way, read-only
// actions are answered from a static dataset fetched once from
// `./data.json` (same directory as index.html): a JSON object keyed by
// action name, each value that action's exact response payload. Every
// other action rejects with a clear "static copy" message. In the live
// Space the `./actions` endpoint works, so this never engages there: a
// successful response, and any application-level error an action returns,
// pass through untouched.
// ---------------------------------------------------------------------------

/** Read-only actions that may be served from the static dataset. */
const STATIC_READ_ACTIONS = new Set([
  "listRuns",
  "getCatalog",
  "getSampleInfo",
  "getQueueStatus",
  "listCustomProviders",
]);

const STATIC_UNAVAILABLE_MESSAGE =
  "Not available in this static copy — open the live tool to run tests.";

type StaticDataset = Record<string, unknown>;

let staticDataPromise: Promise<StaticDataset> | null = null;

/** Resolve `./data.json` the same way the SDK resolves `./actions`. */
function staticDataUrl(): string {
  const href = globalThis.location?.href;
  if (typeof href !== "string" || href.length === 0) return "./data.json";
  const base = new URL(href);
  base.hash = "";
  base.search = "";
  return new URL("./data.json", base).toString();
}

/** Fetch the static dataset once; later calls reuse the same promise. */
function loadStaticData(): Promise<StaticDataset> {
  staticDataPromise ??= (async () => {
    const res = await fetch(staticDataUrl());
    if (!res.ok) throw new Error(`data.json: HTTP ${res.status}`);
    const data: unknown = await res.json();
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("data.json: expected a JSON object keyed by action name");
    }
    return data as StaticDataset;
  })();
  return staticDataPromise;
}

/**
 * True when a failed action call's error body (kept on SpaceActionError's
 * `detail` as `action <name> failed: <status> <body>`) is a JSON object
 * with an `error` field — i.e. a real server answered. A static host's
 * error page is HTML/plain text and does not parse as one.
 */
function detailBodyIsJsonError(detail: string): boolean {
  const marker = " failed: ";
  const idx = detail.indexOf(marker);
  if (idx < 0) return false;
  const rest = detail.slice(idx + marker.length); // "<status> <body>"
  const sp = rest.indexOf(" ");
  if (sp < 0) return false;
  try {
    const parsed: unknown = JSON.parse(rest.slice(sp + 1));
    return parsed !== null && typeof parsed === "object" && "error" in parsed;
  } catch {
    return false;
  }
}

/**
 * True only for transport/404-class failures of the actions call itself:
 * the endpoint unreachable (fetch/network error) or answering
 * 404/405/501 with a non-JSON error page. Application-level errors — a
 * successful response carrying an action error, or a JSON error body from
 * a live server — return false so they surface exactly as before.
 */
function isStaticTransportFailure(error: unknown): boolean {
  if (error instanceof SpaceActionError) {
    // The live Space itself is gone — not a static-host signal.
    if (error.message === "Space is no longer available") return false;
    if (error.status === 0) {
      // The SDK wraps fetch/network failures and non-JSON response
      // bodies as status 0. An application-level error returned in a
      // successful response body surfaces with detail
      // "Error: action <name> error: …", and an auth-refresh failure
      // names itself — both are live-server outcomes, not static hosts.
      return (
        !error.detail.startsWith("Error: action ") &&
        !error.detail.includes("auth refresh")
      );
    }
    if (error.status === 404 || error.status === 405 || error.status === 501) {
      return !detailBodyIsJsonError(error.detail);
    }
    return false;
  }
  // An unwrapped fetch failure (the current SDK wraps these, but a raw
  // TypeError can only mean the request never reached a server).
  return error instanceof TypeError;
}

async function staticFallback(name: string, originalError: unknown): Promise<unknown> {
  let data: StaticDataset;
  try {
    data = await loadStaticData();
  } catch {
    // No static dataset either — the original failure is the honest one.
    throw originalError;
  }
  if (!STATIC_READ_ACTIONS.has(name)) {
    throw new Error(STATIC_UNAVAILABLE_MESSAGE);
  }
  // Keys are action names; tolerate lowercase keys in the dataset too.
  const value = data[name] ?? data[name.toLowerCase()];
  if (value !== undefined) return value;
  // These two have honest empty states when the dataset omits them.
  if (name === "getQueueStatus") return { jobs: [], queued: 0, running: 0 };
  if (name === "listCustomProviders") return { providers: [] };
  throw originalError;
}

function withStaticFallback<T extends object>(client: T): T {
  return new Proxy(client, {
    get(target, prop) {
      const value = Reflect.get(target, prop) as unknown;
      if (typeof prop !== "string" || typeof value !== "function") return value;
      const fn = value as (args: unknown) => Promise<unknown>;
      return async (args: unknown) => {
        try {
          return await fn(args);
        } catch (error) {
          if (!isStaticTransportFailure(error)) throw error;
          return staticFallback(prop, error);
        }
      };
    },
  });
}

export const api = withStaticFallback(liveApi);

// Re-exported for convenience so client code can do
//
//     import { api, type ApiResponse } from "./api";
//     type Article = ApiResponse<typeof api, "listArticles">["articles"][number];
//
// They are also available directly from "@hatch/space-sdk/client".
export type { ApiRequest, ApiResponse } from "@hatch/space-sdk/client";
