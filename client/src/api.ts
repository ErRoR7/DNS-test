import type { ActionMap, SharedActionName } from "../../shared/types";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const STATIC_READ_ACTIONS = new Set<string>([
  "listRuns",
  "getCatalog",
  "getSampleInfo",
  "getQueueStatus",
  "listCustomProviders",
]);

const STATIC_UNAVAILABLE_MESSAGE =
  "Read-only static snapshot — run the local server (`bun run start`) to execute live DNS tests.";

type StaticDataset = Record<string, unknown>;

let staticDataPromise: Promise<StaticDataset> | null = null;
let staticModeDetected = false;
const staticModeListeners = new Set<() => void>();

export function isStaticMode(): boolean {
  return staticModeDetected;
}

export function subscribeStaticMode(listener: () => void): () => void {
  staticModeListeners.add(listener);
  return () => {
    staticModeListeners.delete(listener);
  };
}

function markStaticMode(): void {
  if (!staticModeDetected) {
    staticModeDetected = true;
    for (const fn of staticModeListeners) fn();
  }
}

function staticDataUrl(): string {
  const href = globalThis.location?.href;
  if (typeof href !== "string" || href.length === 0) return "./data.json";
  const base = new URL(href);
  base.hash = "";
  base.search = "";
  return new URL("./data.json", base).toString();
}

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

async function staticFallback(name: string, originalError: unknown): Promise<unknown> {
  let data: StaticDataset;
  try {
    data = await loadStaticData();
  } catch {
    throw originalError;
  }
  markStaticMode();
  if (!STATIC_READ_ACTIONS.has(name)) {
    throw new Error(STATIC_UNAVAILABLE_MESSAGE);
  }
  const value = data[name] ?? data[name.toLowerCase()];
  if (value !== undefined) return value;
  if (name === "getQueueStatus") return { jobs: [], queued: 0, running: 0 };
  if (name === "listCustomProviders") return { providers: [] };
  throw originalError;
}

async function callAction<K extends SharedActionName>(
  name: K,
  args: ActionMap[K]["req"],
): Promise<ActionMap[K]["res"]> {
  if (staticModeDetected) {
    return (await staticFallback(name, new Error(STATIC_UNAVAILABLE_MESSAGE))) as ActionMap[K]["res"];
  }

  let res: Response;
  try {
    res = await fetch(`./api/actions/${encodeURIComponent(name)}`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(args ?? {}),
    });
  } catch (networkErr) {
    return (await staticFallback(name, networkErr)) as ActionMap[K]["res"];
  }

  const contentType = res.headers.get("content-type") ?? "";
  const isJson = contentType.includes("application/json");

  if (!res.ok) {
    if (isJson) {
      let msg = `Action ${name} failed (HTTP ${res.status})`;
      try {
        const body = (await res.json()) as { error?: string };
        if (typeof body.error === "string" && body.error.length > 0) msg = body.error;
      } catch { /* ignore */ }
      throw new ApiError(msg, res.status);
    }
    // Non-JSON 404/405/501 comes from a static host (e.g. GitHub Pages)
    if (res.status === 404 || res.status === 405 || res.status === 501) {
      return (await staticFallback(name, new ApiError(`HTTP ${res.status}`, res.status))) as ActionMap[K]["res"];
    }
    throw new ApiError(`Action ${name} failed (HTTP ${res.status})`, res.status);
  }

  if (!isJson) {
    return (await staticFallback(name, new ApiError("Non-JSON response from server", res.status))) as ActionMap[K]["res"];
  }

  return (await res.json()) as ActionMap[K]["res"];
}

type ActionClient = {
  [K in SharedActionName]: (args: ActionMap[K]["req"]) => Promise<ActionMap[K]["res"]>;
};

export const api: ActionClient = new Proxy({} as ActionClient, {
  get(_target, prop) {
    if (typeof prop !== "string") return undefined;
    return (args: unknown) => callAction(prop as SharedActionName, args as never);
  },
});
