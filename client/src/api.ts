import type { ActionMap, Provider, Run, SharedActionName } from "../../shared/types";
import {
  cancelBrowserJob,
  checkPrivacyInBrowser,
  deleteLocalCustomProvider,
  deleteLocalRun,
  diffLocalRuns,
  enqueueBrowserTests,
  getBrowserQueueStatus,
  getBrowserSampleDomains,
  getLocalCustomProviders,
  getLocalRunDetail,
  getLocalRuns,
  lookupDomainInBrowser,
  saveLocalCustomProvider,
  validateBrowserProvider,
} from "./browserRunner";
import { testCustomDnsInBrowser } from "./myDnsTest";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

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

async function browserFallback<K extends SharedActionName>(
  name: K,
  args: ActionMap[K]["req"],
  originalError: unknown,
): Promise<ActionMap[K]["res"]> {
  let data: StaticDataset;
  try {
    data = await loadStaticData();
  } catch {
    throw originalError;
  }
  markStaticMode();

  const snapshotCatalog = ((data.getCatalog as { providers?: Provider[] } | undefined)?.providers ?? []) as Provider[];
  const snapshotRuns = ((data.listRuns as { runs?: Run[] } | undefined)?.runs ?? []) as Run[];

  switch (name) {
    case "getCatalog":
      return (data.getCatalog ?? { providers: [] }) as ActionMap[K]["res"];
    case "getSampleInfo":
      return (data.getSampleInfo ?? { samples: [], sample_set_id: "", note: null }) as ActionMap[K]["res"];
    case "getSampleDomains":
      return getBrowserSampleDomains() as ActionMap[K]["res"];
    case "listRuns": {
      const local = getLocalRuns();
      const merged = [...local, ...snapshotRuns].sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
      );
      return { runs: merged } as ActionMap[K]["res"];
    }
    case "getQueueStatus":
      return getBrowserQueueStatus() as ActionMap[K]["res"];
    case "enqueueTests": {
      const a = args as ActionMap["enqueueTests"]["req"];
      return enqueueBrowserTests(a.items, snapshotCatalog, a.kind ?? "single", a.customDomains) as ActionMap[K]["res"];
    }
    case "baselineAll": {
      const items = snapshotCatalog.map((p) => ({ providerKey: p.key }));
      const r = enqueueBrowserTests(items, snapshotCatalog, "baseline");
      return {
        enqueued: r.enqueued.length,
        skipped_duplicates: r.skipped_duplicates.length,
        sample_set_id: "browser-live",
      } as ActionMap[K]["res"];
    }
    case "cancelJob": {
      const a = args as ActionMap["cancelJob"]["req"];
      return cancelBrowserJob(a.jobId) as ActionMap[K]["res"];
    }
    case "validateProvider": {
      const a = args as ActionMap["validateProvider"]["req"];
      return (await validateBrowserProvider(a.dohUrl)) as ActionMap[K]["res"];
    }
    case "listCustomProviders":
      return { providers: getLocalCustomProviders() } as ActionMap[K]["res"];
    case "saveCustomProvider": {
      const a = args as ActionMap["saveCustomProvider"]["req"];
      const check = await validateBrowserProvider(a.dohUrl);
      if (!check.ok) throw new Error(check.message);
      return { id: saveLocalCustomProvider(a.label, a.dohUrl) } as ActionMap[K]["res"];
    }
    case "deleteCustomProvider": {
      const a = args as ActionMap["deleteCustomProvider"]["req"];
      deleteLocalCustomProvider(a.id);
      return { ok: true } as ActionMap[K]["res"];
    }
    case "deleteRun": {
      const a = args as ActionMap["deleteRun"]["req"];
      deleteLocalRun(a.runId);
      return { ok: true } as ActionMap[K]["res"];
    }
    case "getRunDetail": {
      const a = args as ActionMap["getRunDetail"]["req"];
      return { detail: getLocalRunDetail(a.runId) } as ActionMap[K]["res"];
    }
    case "diffRuns": {
      const a = args as ActionMap["diffRuns"]["req"];
      const merged = [...getLocalRuns(), ...snapshotRuns];
      return diffLocalRuns(a.runA, a.runB, merged) as ActionMap[K]["res"];
    }
    case "lookupDomain": {
      const a = args as ActionMap["lookupDomain"]["req"];
      return (await lookupDomainInBrowser(a.domain, a.qtype ?? "A", snapshotCatalog)) as ActionMap[K]["res"];
    }
    case "checkPrivacyProtocols": {
      const a = args as ActionMap["checkPrivacyProtocols"]["req"];
      const def = snapshotCatalog.find((p) => p.key === a.providerKey);
      if (!def) throw new Error(`Unknown provider: ${a.providerKey}`);
      return (await checkPrivacyInBrowser(def)) as ActionMap[K]["res"];
    }
    case "testCustomDns": {
      const a = args as ActionMap["testCustomDns"]["req"];
      return (await testCustomDnsInBrowser(a.address)) as ActionMap[K]["res"];
    }
    case "probeProtocols":
      throw new Error(
        "Raw TCP/53 and DoT/853 socket probes require the local server (`bun run start`); browsers only allow HTTPS (DoH).",
      );
    case "refreshSamples":
      throw new Error(
        "Refreshing live phishing/NRD feeds requires the local server (`bun run start`). Browser re-runs use the built-in curated set.",
      );
    default:
      throw originalError;
  }
}

async function callAction<K extends SharedActionName>(
  name: K,
  args: ActionMap[K]["req"],
): Promise<ActionMap[K]["res"]> {
  if (staticModeDetected) {
    return browserFallback(name, args, new Error("Static browser mode"));
  }

  let res: Response;
  try {
    const token = globalThis.localStorage?.getItem("dns-test-token") ?? undefined;
    res = await fetch(`./api/actions/${encodeURIComponent(name)}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...(token ? { "x-dns-test-token": token } : {}),
      },
      body: JSON.stringify(args ?? {}),
    });
    if (res.status === 401 && typeof globalThis.prompt === "function") {
      const entered = globalThis.prompt("This server requires an access token (DNS_TEST_TOKEN):");
      if (entered) {
        globalThis.localStorage?.setItem("dns-test-token", entered);
        return callAction(name, args);
      }
    }
  } catch (networkErr) {
    return browserFallback(name, args, networkErr);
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
    if (res.status === 404 || res.status === 405 || res.status === 501) {
      return browserFallback(name, args, new ApiError(`HTTP ${res.status}`, res.status));
    }
    throw new ApiError(`Action ${name} failed (HTTP ${res.status})`, res.status);
  }

  if (!isJson) {
    return browserFallback(name, args, new ApiError("Non-JSON response from server", res.status));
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
