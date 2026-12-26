import { describe, expect, it } from "bun:test";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { countCompletedProviders, evaluateSnapshotGate, writeFileAtomic } from "../cli/snapshotGate";
import { DohError, buildPinnedRequest, isQuad9DohUrl, shouldFallbackToJsonGet } from "../dns/doh";
import { revalidateCustomJob } from "../queue/scheduler";
import {
  fetchFeedWithSafeRedirects,
  mergeSampleSets,
  retryWithBackoff,
  type SampleSet,
} from "../samples/store";
import {
  GUARDED_ACTIONS,
  BodyTooLargeError,
  RateLimiter,
  readBodyCapped,
  tokenMatches,
} from "../security/httpGuard";
import { isBlockedHostname, resolveSafeDohUrl } from "../security/ssrf";

describe("Snapshot publish gate", () => {
  it("requires >=80% of catalog and at least 1 completion", () => {
    expect(evaluateSnapshotGate(30, 30).ok).toBe(true);
    expect(evaluateSnapshotGate(24, 30).ok).toBe(true);
    expect(evaluateSnapshotGate(23, 30).ok).toBe(false);
    expect(evaluateSnapshotGate(0, 30).ok).toBe(false);
    expect(evaluateSnapshotGate(0, 0).ok).toBe(false);
    expect(evaluateSnapshotGate(1, 1).ok).toBe(true);
    expect(evaluateSnapshotGate(23, 30).required).toBe(24);
  });

  it("counts distinct completed catalog providers for the sample set only", () => {
    const runs = [
      { provider_key: "a", status: "complete", sample_set_id: "ss-1" },
      { provider_key: "a", status: "complete", sample_set_id: "ss-1" },
      { provider_key: "b", status: "failed", sample_set_id: "ss-1" },
      { provider_key: "c", status: "complete", sample_set_id: "ss-old" },
      { provider_key: "custom:x", status: "complete", sample_set_id: "ss-1" },
    ];
    expect(countCompletedProviders(runs, "ss-1", new Set(["a", "b", "c"]))).toBe(1);
  });

  it("writes atomically via tmp+rename, leaving no tmp file", () => {
    const dir = mkdtempSync(join(tmpdir(), "snapshot-gate-"));
    const path = join(dir, "data.json");
    writeFileAtomic(path, '{"ok":true}');
    expect(readFileSync(path, "utf8")).toBe('{"ok":true}');
    expect(readdirSync(dir)).toEqual(["data.json"]);
    writeFileAtomic(path, '{"ok":2}');
    expect(readFileSync(path, "utf8")).toBe('{"ok":2}');
  });
});

describe("HTTP guards", () => {
  it("token check: unset token disables auth, mismatch rejected", () => {
    expect(tokenMatches(null, undefined)).toBe(true);
    expect(tokenMatches("secret", "secret")).toBe(true);
    expect(tokenMatches("wrong", "secret")).toBe(false);
    expect(tokenMatches(null, "secret")).toBe(false);
    expect(tokenMatches("secret-longer", "secret")).toBe(false);
  });

  it("guards mutating/outbound actions but not reads", () => {
    for (const name of ["baselineAll", "deleteRun", "refreshSamples"]) {
      expect(GUARDED_ACTIONS.has(name)).toBe(true);
    }
    for (const name of ["getCatalog", "listRuns", "getSampleInfo"]) {
      expect(GUARDED_ACTIONS.has(name)).toBe(false);
    }
  });

  it("rate limiter allows up to the limit then 429s until the window rolls", () => {
    const limiter = new RateLimiter(3, 60_000);
    const t0 = 1_000_000;
    expect(limiter.check("1.2.3.4", t0).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", t0 + 1).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", t0 + 2).allowed).toBe(true);
    const denied = limiter.check("1.2.3.4", t0 + 3);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterMs).toBeGreaterThan(0);
    expect(limiter.check("5.6.7.8", t0 + 3).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", t0 + 60_001).allowed).toBe(true);
  });

  it("body cap rejects oversize declared and streamed bodies", async () => {
    const small = new Request("http://x/", { method: "POST", body: "{}" });
    expect(await readBodyCapped(small, 1024)).toBe("{}");
    const big = new Request("http://x/", { method: "POST", body: "x".repeat(2048) });
    await expect(readBodyCapped(big, 1024)).rejects.toBeInstanceOf(BodyTooLargeError);
  });
});

describe("SSRF re-validation and pinning", () => {
  it("resolveSafeDohUrl returns validated IPs, IPv4 first", async () => {
    const target = await resolveSafeDohUrl("https://dns.example.com/dns-query", async () => [
      "2606:4700:4700::1111",
      "1.1.1.1",
      "1.1.1.1",
    ]);
    expect(target.pinnedIps).toEqual(["1.1.1.1", "2606:4700:4700::1111"]);
    expect(target.hostname).toBe("dns.example.com");
  });

  it("unified blocked-suffix list covers .lan/.home/.corp etc.", () => {
    for (const host of ["x.localhost", "x.local", "x.lan", "x.home", "x.internal", "x.corp", "x.home.arpa"]) {
      expect(isBlockedHostname(host)).toBe(true);
    }
    expect(isBlockedHostname("dns.example.com")).toBe(false);
  });

  it("buildPinnedRequest connects to IP but keeps Host/SNI hostname", () => {
    const pinned = buildPinnedRequest("https://dns.example.com/dns-query?a=1", "1.1.1.1");
    expect(pinned.url).toBe("https://1.1.1.1/dns-query?a=1");
    expect(pinned.hostHeader).toBe("dns.example.com");
    expect(pinned.serverName).toBe("dns.example.com");
    expect(buildPinnedRequest("https://dns.example.com/dns-query", "2606:4700:4700::1111").url).toBe(
      "https://[2606:4700:4700::1111]/dns-query",
    );
  });

  it("scheduler re-validates stored custom jobs at run time", async () => {
    await expect(
      revalidateCustomJob({ isCustom: 1, dohUrl: "https://rebind.example.com/dns-query" }, async () => ["127.0.0.1"]),
    ).rejects.toThrow(/private, loopback/i);
    await expect(
      revalidateCustomJob({ isCustom: 1, dohUrl: "https://dns.example.com/dns-query" }, async () => ["1.1.1.1"]),
    ).resolves.toEqual(["1.1.1.1"]);
    await expect(
      revalidateCustomJob({ isCustom: 0, dohUrl: "https://dns.google/dns-query" }, async () => ["127.0.0.1"]),
    ).resolves.toBeUndefined();
  });

  it("quad9 check is hostname-exact, not substring", () => {
    expect(isQuad9DohUrl("https://dns.quad9.net/dns-query")).toBe(true);
    expect(isQuad9DohUrl("https://dns10.quad9.net/dns-query")).toBe(true);
    expect(isQuad9DohUrl("https://evilquad9.net/dns-query")).toBe(false);
    expect(isQuad9DohUrl("https://example.com/quad9.net")).toBe(false);
  });
});

describe("DoH POST->GET fallback decision", () => {
  const http = (status: number) => new DohError(`HTTP ${status}`, { kind: "http", status });
  it("falls back only on POST-unsupported signals", () => {
    for (const status of [400, 404, 405, 415, 501]) {
      expect(shouldFallbackToJsonGet(http(status))).toBe(true);
    }
    expect(shouldFallbackToJsonGet(new DohError("bad", { kind: "parse" }))).toBe(true);
  });
  it("never falls back on throttle/server/timeout/network/redirect", () => {
    for (const status of [401, 403, 429, 500, 502, 503, 504]) {
      expect(shouldFallbackToJsonGet(http(status))).toBe(false);
    }
    for (const kind of ["timeout", "network", "redirect", "oversize"] as const) {
      expect(shouldFallbackToJsonGet(new DohError("x", { kind }))).toBe(false);
    }
    expect(shouldFallbackToJsonGet(new Error("x"))).toBe(false);
  });
});

function sampleSet(category: string, count: number, fetchedAt: Date, sourceDate = "2026-12-25"): SampleSet {
  return {
    category,
    domains: Array.from({ length: count }, (_, i) => `${category}-${i}.example.com`),
    sources: {},
    rawCount: count,
    sourceDate,
    fetchedAt,
  };
}

const FULL_COUNTS: Record<string, number> = {
  ads: 100, trackers: 100, malware: 200, phishing: 100, adult: 100, nrd: 100,
  overblock1: 25, overblock2: 25, cname: 14,
};
function fullSets(fetchedAt: Date): SampleSet[] {
  return Object.entries(FULL_COUNTS).map(([cat, n]) => sampleSet(cat, n, fetchedAt));
}

describe("Sample merge resilience", () => {
  const now = new Date("2026-12-26T12:00:00Z");

  it("fresh complete build replaces everything", () => {
    const merged = mergeSampleSets(fullSets(new Date("2026-12-25T00:00:00Z")), fullSets(now), now);
    expect(merged.failures).toEqual([]);
    expect(merged.staleCategories).toEqual([]);
    expect(merged.freshCategories.length).toBe(9);
  });

  it("one failed category carries previous set marked stale, keeping fetchedAt", () => {
    const prev = fullSets(new Date("2026-12-25T00:00:00Z"));
    const built = fullSets(now).filter((s) => s.category !== "nrd");
    const merged = mergeSampleSets(prev, built, now);
    expect(merged.failures).toEqual([]);
    expect(merged.staleCategories).toEqual(["nrd"]);
    const nrd = merged.sets.find((s) => s.category === "nrd")!;
    expect(nrd.fetchedAt.toISOString()).toBe("2026-12-25T00:00:00.000Z");
    expect(nrd.sourceDate).toContain("(stale");
  });

  it("below-minimum built category counts as failed, not refreshed", () => {
    const prev = fullSets(new Date("2026-12-25T00:00:00Z"));
    const built = fullSets(now).map((s) => (s.category === "ads" ? sampleSet("ads", 10, now) : s));
    const merged = mergeSampleSets(prev, built, now);
    expect(merged.staleCategories).toEqual(["ads"]);
    expect(merged.sets.find((s) => s.category === "ads")!.domains.length).toBe(100);
  });

  it("fresh DB (no previous) with a missing category is a hard failure", () => {
    const built = fullSets(now).filter((s) => s.category !== "malware");
    const merged = mergeSampleSets([], built, now);
    expect(merged.failures.length).toBe(1);
    expect(merged.failures[0]).toContain("malware");
    expect(merged.failures[0]).toContain("no previous set");
  });

  it("previous set older than the stale-carry window is not laundered", () => {
    const prev = fullSets(new Date("2026-12-10T00:00:00Z"));
    const built = fullSets(now).filter((s) => s.category !== "nrd");
    const merged = mergeSampleSets(prev, built, now);
    expect(merged.failures.length).toBe(1);
    expect(merged.staleCategories).toEqual([]);
  });

  it("retryWithBackoff retries then succeeds, and rethrows after attempts", async () => {
    let calls = 0;
    const ok = await retryWithBackoff(
      async () => {
        calls++;
        if (calls < 3) throw new Error("blip");
        return "ok";
      },
      3,
      [1, 1],
      async () => {},
    );
    expect(ok).toBe("ok");
    expect(calls).toBe(3);
    await expect(
      retryWithBackoff(async () => { throw new Error("down"); }, 3, [1, 1], async () => {}),
    ).rejects.toThrow("down");
  });

  it("feed redirects: https cross-host allowed, downgrade and loops refused", async () => {
    const redirectTo = (location: string) =>
      new Response(null, { status: 302, headers: { location } });
    // Mock resolver: every hop validates + pins without real DNS. The fetch
    // mock therefore sees the pinned IP URL and the original Host header.
    const resolveFn = async () => ["93.184.216.34"];
    const okFetch = (async (_url: string, init?: RequestInit) =>
      new Headers(init?.headers).get("host") === "old.example.com"
        ? redirectTo("https://cdn.example.net/feed.txt")
        : new Response("a.example.com\n", { status: 200 })) as unknown as typeof fetch;
    const res = await fetchFeedWithSafeRedirects("https://old.example.com/feed.txt", {}, okFetch, { resolveFn });
    expect(res.status).toBe(200);

    const downgradeFetch = (async () => redirectTo("http://cdn.example.net/feed.txt")) as unknown as typeof fetch;
    await expect(
      fetchFeedWithSafeRedirects("https://old.example.com/feed.txt", {}, downgradeFetch, { resolveFn }),
    ).rejects.toThrow(/non-https/);

    const loopFetch = (async () => redirectTo("https://old.example.com/feed.txt")) as unknown as typeof fetch;
    await expect(
      fetchFeedWithSafeRedirects("https://old.example.com/feed.txt", {}, loopFetch, { resolveFn }),
    ).rejects.toThrow(/redirects/);
  });
});

describe("Worker proxy validation", () => {
  it("validates method, port, credentials, allowlist; rate limits per IP", async () => {
    // Dynamic import: workers/ is outside the server tsconfig rootDir.
    const worker = (await import("../../../workers/doh-proxy.js" as string)) as {
      validateTarget: (t: string | null) => { ok: boolean; status?: number };
      isMethodAllowed: (m: string) => boolean;
      createRateLimiter: (limit: number, windowMs: number) => {
        check: (key: string, now?: number) => { allowed: boolean };
      };
      readCapped: (body: ReadableStream<Uint8Array> | null, max: number) => Promise<Uint8Array | null>;
    };
    expect(worker.validateTarget("https://dns.google/dns-query").ok).toBe(true);
    expect(worker.validateTarget("https://dns.google:443/dns-query").ok).toBe(true);
    expect(worker.validateTarget("https://dns.google:8443/dns-query").ok).toBe(false);
    expect(worker.validateTarget("http://dns.google/dns-query").ok).toBe(false);
    expect(worker.validateTarget("https://user:pass@dns.google/dns-query").ok).toBe(false);
    expect(worker.validateTarget("https://evil.example.com/dns-query").ok).toBe(false);
    expect(worker.validateTarget(null).ok).toBe(false);
    expect(worker.isMethodAllowed("GET")).toBe(true);
    expect(worker.isMethodAllowed("POST")).toBe(true);
    expect(worker.isMethodAllowed("DELETE")).toBe(false);

    const limiter = worker.createRateLimiter(2, 60_000);
    expect(limiter.check("1.2.3.4", 0).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", 1).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", 2).allowed).toBe(false);
    expect(limiter.check("5.6.7.8", 2).allowed).toBe(true);

    const body = new Response("x".repeat(100)).body;
    expect(await worker.readCapped(body, 50)).toBeNull();
  });
});
