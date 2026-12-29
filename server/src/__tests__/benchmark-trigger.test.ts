import { describe, expect, it } from "bun:test";

type WorkerModule = {
  dispatchWorkflow: (
    env: Record<string, string | undefined>,
    opts?: {
      fetchImpl?: typeof fetch;
      sleepImpl?: (ms: number) => Promise<void>;
      retryDelayMs?: number;
    },
  ) => Promise<{ ok: boolean; status: number; attempts: number; url: string; ref: string }>;
  default: {
    scheduled: (event: { cron?: string }, env: Record<string, string | undefined>) => Promise<void>;
    fetch: () => Promise<Response>;
  };
};

const loadWorker = async (): Promise<WorkerModule> =>
  (await import("../../../workers/benchmark-trigger/index.js" as string)) as WorkerModule;

describe("Cloudflare benchmark-trigger worker", () => {
  it("dispatches workflow_dispatch to the GitHub REST API with minimal headers", async () => {
    const worker = await loadWorker();
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      return new Response(null, { status: 204 });
    }) as typeof fetch;

    const result = await worker.dispatchWorkflow(
      {
        GITHUB_TOKEN: "ghp_super_secret_test_token",
        GITHUB_OWNER: "ErRoR7",
        GITHUB_REPO: "DNS-test",
        GITHUB_WORKFLOW: "refresh-benchmark.yml",
        GITHUB_REF: "main",
      },
      { fetchImpl, retryDelayMs: 0 },
    );

    expect(result.ok).toBe(true);
    expect(result.status).toBe(204);
    expect(result.attempts).toBe(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(
      "https://api.github.com/repos/ErRoR7/DNS-test/actions/workflows/refresh-benchmark.yml/dispatches",
    );
    expect(calls[0]!.init.method).toBe("POST");
    expect(calls[0]!.init.body).toBe(JSON.stringify({ ref: "main" }));
    const headers = calls[0]!.init.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer ghp_super_secret_test_token");
    expect(headers["X-GitHub-Api-Version"]).toBe("2022-11-28");
    expect(headers["User-Agent"]).toBeTruthy();
  });

  it("refuses to run without GITHUB_TOKEN or with invalid repo path segments", async () => {
    const worker = await loadWorker();
    await expect(worker.dispatchWorkflow({})).rejects.toThrow(/Missing GITHUB_TOKEN/);
    await expect(
      worker.dispatchWorkflow({ GITHUB_TOKEN: "tok", GITHUB_REPO: "evil/../../x" }),
    ).rejects.toThrow(/Invalid GITHUB_REPO/);
  });

  it("retries once on transient 503 and succeeds on attempt 2", async () => {
    const worker = await loadWorker();
    let count = 0;
    const sleeps: number[] = [];
    const fetchImpl = (async () => {
      count++;
      return count === 1 ? new Response("upstream down", { status: 503 }) : new Response(null, { status: 204 });
    }) as unknown as typeof fetch;

    const result = await worker.dispatchWorkflow(
      { GITHUB_TOKEN: "tok_123" },
      { fetchImpl, sleepImpl: async (ms) => void sleeps.push(ms), retryDelayMs: 25 },
    );
    expect(result.attempts).toBe(2);
    expect(sleeps).toEqual([25]);
  });

  it("does not retry 403 and scrubs the token from error messages", async () => {
    const worker = await loadWorker();
    let count = 0;
    const secret = "ghp_do_not_leak_me";
    const fetchImpl = (async () => {
      count++;
      return new Response(`bad token ${secret}`, { status: 403 });
    }) as unknown as typeof fetch;

    await expect(
      worker.dispatchWorkflow({ GITHUB_TOKEN: secret }, { fetchImpl, retryDelayMs: 0 }),
    ).rejects.toThrow(/HTTP 403: bad token \[REDACTED\]/);
    expect(count).toBe(1);
  });

  it("rejects HTTP fetch requests with 405 Method Not Allowed and Allow header", async () => {
    const worker = await loadWorker();
    const res = await worker.default.fetch();
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("");
  });

  it("scrubs token before slicing when it crosses index 300 in error body", async () => {
    const worker = await loadWorker();
    const secret = "ghp_crossing_boundary_secret_12345";
    const fetchImpl = (async () =>
      new Response(`${"x".repeat(290)}${secret}`, { status: 403 })) as unknown as typeof fetch;

    try {
      await worker.dispatchWorkflow({ GITHUB_TOKEN: secret }, { fetchImpl, retryDelayMs: 0 });
      throw new Error("expected throw");
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      expect(msg).not.toContain("ghp_");
      expect(msg).toContain("[REDACTED]");
    }
  });

  it("rejects dot-only path segments", async () => {
    const worker = await loadWorker();
    await expect(worker.dispatchWorkflow({ GITHUB_TOKEN: "tok", GITHUB_REPO: ".." })).rejects.toThrow(/Invalid GITHUB_REPO/);
    await expect(worker.dispatchWorkflow({ GITHUB_TOKEN: "tok", GITHUB_OWNER: "." })).rejects.toThrow(/Invalid GITHUB_OWNER/);
  });

  it("honors Retry-After header on HTTP 429", async () => {
    const worker = await loadWorker();
    let count = 0;
    const sleeps: number[] = [];
    const fetchImpl = (async () => {
      count++;
      return count === 1
        ? new Response("slow down", { status: 429, headers: { "retry-after": "2" } })
        : new Response(null, { status: 204 });
    }) as unknown as typeof fetch;

    const result = await worker.dispatchWorkflow(
      { GITHUB_TOKEN: "tok_123" },
      { fetchImpl, sleepImpl: async (ms) => void sleeps.push(ms), retryDelayMs: 25 },
    );
    expect(result.attempts).toBe(2);
    expect(sleeps).toEqual([2000]);
  });
});
