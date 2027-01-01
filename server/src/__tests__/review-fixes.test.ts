import { describe, expect, test } from "bun:test";
import { isIPv4, isIPv6 } from "node:net";
import { computeScore, latencyPoints, type ScoreInput } from "../../../shared/scoring";
import { providerIps } from "../../../shared/providerIps";
import { pruneRunsToRetention } from "../../../shared/retention";
import { checkPostCsrf } from "../security/httpGuard";
import { CORRECTNESS_ZONES } from "../runner/suites";
import { CATALOG } from "../data/catalog";

function baseUnfiltered(overrides: Partial<ScoreInput> = {}): ScoreInput {
  return {
    isControl: false,
    track: "unfiltered",
    scope: "Control",
    malwareBlocked: 0,
    malwareTested: 150,
    adsBlocked: 0,
    adsTested: 150,
    trackersBlocked: 0,
    trackersTested: 150,
    nrdBlocked: 0,
    nrdTested: 150,
    adultBlocked: 0,
    adultTested: 150,
    phishingBlocked: 0,
    phishingTested: 150,
    latencyMedianMs: 20,
    latencyP95Ms: 45,
    reliabilityRate: 1,
    correctnessPassed: 35,
    correctnessTested: 35,
    correctnessNxdomainTested: 10,
    protocolPoints: 10,
    tier1Blocked: 0,
    tier2Blocked: 0,
    overblockTested: 49,
    dnssecPoints: 10,
    errorRate: 0,
    ...overrides,
  };
}

describe("review fixes: CSRF guard", () => {
  test("allows same-origin JSON POST and missing Origin/Sec-Fetch-Site", () => {
    const ok = new Request("http://127.0.0.1:3000/api/actions/listRuns", {
      method: "POST",
      headers: {
        origin: "http://127.0.0.1:3000",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
      },
      body: "{}",
    });
    expect(checkPostCsrf(ok)).toBeNull();
  });

  test("rejects cross-site Sec-Fetch-Site", () => {
    const req = new Request("http://127.0.0.1:3000/api/actions/deleteRun", {
      method: "POST",
      headers: { "sec-fetch-site": "cross-site", "content-type": "application/json" },
      body: "{}",
    });
    expect(checkPostCsrf(req)).toContain("Cross-site");
  });

  test("rejects mismatched Origin", () => {
    const req = new Request("http://127.0.0.1:3000/api/actions/deleteRun", {
      method: "POST",
      headers: { origin: "https://evil.example", "content-type": "application/json" },
      body: "{}",
    });
    expect(checkPostCsrf(req)).toContain("Origin mismatch");
  });

  test("rejects non-JSON Content-Type", () => {
    const req = new Request("http://127.0.0.1:3000/actions", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "action=baselineAll",
    });
    expect(checkPostCsrf(req)).toContain("application/json");
  });
});

describe("review fixes: computeScore hardening", () => {
  test("rejects NaN, Infinity, and negative latency", () => {
    expect(latencyPoints(-5, 10)).toBe(0);
    expect(latencyPoints(10, -1)).toBe(20);
    expect(latencyPoints(Number.NaN, 10)).toBe(0);
    expect(latencyPoints(Number.POSITIVE_INFINITY, 10)).toBe(0);

    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, -10]) {
      const res = computeScore(baseUnfiltered({ latencyMedianMs: bad }));
      expect(res.status).toBe("incomplete");
      expect(res.score).toBeNull();
      expect(res.flags).toContain("latency-unmeasured");
    }
  });

  test("never poisons score to NaN on non-finite dnssec/reliability/protocol/errorRate", () => {
    const r1 = computeScore(baseUnfiltered({ dnssecPoints: Number.NaN }));
    expect(Number.isFinite(r1.score)).toBe(true);
    expect(r1.flags).toContain("dnssec-unmeasured");

    const r2 = computeScore(baseUnfiltered({ reliabilityRate: Number.NaN }));
    expect(Number.isFinite(r2.score)).toBe(true);
    expect(r2.flags).toContain("reliability-unmeasured");

    const r3 = computeScore(baseUnfiltered({ protocolPoints: Number.NaN }));
    expect(Number.isFinite(r3.score)).toBe(true);
    expect(r3.flags).toContain("protocol-unmeasured");

    const r4 = computeScore(baseUnfiltered({ errorRate: Number.NaN }));
    expect(r4.status).toBe("unreliable");
    expect(r4.degraded).toBe(true);
  });

  test("clamps negative overblock counts to 0", () => {
    const clean = computeScore(
      baseUnfiltered({ track: "privacy", scope: "Ads & Trackers", adsBlocked: 100, trackersBlocked: 100, malwareBlocked: 100, tier1Blocked: 0, tier2Blocked: 0 }),
    );
    const neg = computeScore(
      baseUnfiltered({ track: "privacy", scope: "Ads & Trackers", adsBlocked: 100, trackersBlocked: 100, malwareBlocked: 100, tier1Blocked: -5, tier2Blocked: -5 }),
    );
    expect(neg.score).toBe(clean.score);
  });

  test("requires raw NXDOMAIN probes >= 8 even when Tier-1 probes are folded in", () => {
    const res = computeScore(
      baseUnfiltered({ correctnessPassed: 25, correctnessTested: 25, correctnessNxdomainTested: 0 }),
    );
    expect(res.status).toBe("incomplete");
    expect(res.score).toBeNull();
    expect(res.flags).toContain("correctness-undertested");
  });

  test("marks unfiltered run partial with latency-unreliable flag when flagged", () => {
    const res = computeScore(baseUnfiltered({ latencyUnreliable: true }));
    expect(res.status).toBe("partial");
    expect(res.flags).toContain("latency-unreliable");
  });
});

describe("review fixes: providerIps, retention, correctness zones, catalog", () => {
  test("providerIps rejects invalid IPv4 octets and trims blank structured fields", () => {
    expect(providerIps({ ips: "999.999.999.999 · 1.1.1.1" }).primary).toBe("1.1.1.1");
    expect(providerIps({ primaryIp: "   ", secondaryIp: "  ", ips: "8.8.8.8 · 8.8.4.4" })).toEqual({
      primary: "8.8.8.8",
      secondary: "8.8.4.4",
      primaryIpv6: null,
      secondaryIpv6: null,
    });
  });

  test("pruneRunsToRetention fails safe on NaN nowMs and handles unsorted inputs", () => {
    const runs = [
      { provider_key: "a", created_at: "2026-01-01T00:00:00Z" },
      { provider_key: "a", created_at: "2026-02-01T00:00:00Z" },
    ];
    expect(pruneRunsToRetention(runs, Number.NaN)).toHaveLength(2);
    const pruned = pruneRunsToRetention(runs, Date.parse("2026-12-26T00:00:00Z"));
    expect(pruned).toEqual([{ provider_key: "a", created_at: "2026-02-01T00:00:00Z" }]);
  });

  test("CORRECTNESS_ZONES excludes zones with RFC 9824 NODATA denial", () => {
    for (const bad of ["example.com", "example.org", "ietf.org"]) {
      expect(CORRECTNESS_ZONES).not.toContain(bad);
    }
  });

  test("all catalog IPv4/IPv6 pairs pass node:net validation", () => {
    for (const p of CATALOG) {
      if (p.primaryIp) expect(isIPv4(p.primaryIp)).toBe(true);
      if (p.secondaryIp) expect(isIPv4(p.secondaryIp)).toBe(true);
      if (p.primaryIpv6) expect(isIPv6(p.primaryIpv6)).toBe(true);
      if (p.secondaryIpv6) expect(isIPv6(p.secondaryIpv6)).toBe(true);
    }
  });

  test("providerIps respects explicit null primaryIp and strips placeholder dashes", () => {
    expect(providerIps({ primaryIp: null, secondaryIp: null, ips: "1.1.1.1 · 1.0.0.1" })).toEqual({
      primary: null,
      secondary: null,
      primaryIpv6: null,
      secondaryIpv6: null,
    });
    expect(providerIps({ primaryIp: "—", secondaryIp: "n/a", ips: "8.8.8.8" })).toEqual({
      primary: "8.8.8.8",
      secondary: null,
      primaryIpv6: null,
      secondaryIpv6: null,
    });
  });

  test("ssrf blocks Teredo, discard-only, and benchmarking IPv6 ranges", async () => {
    const { ipBlocked } = await import("../security/ssrf");
    expect(ipBlocked("2001::1", true)).toBe(true);
    expect(ipBlocked("100::1", true)).toBe(true);
    expect(ipBlocked("2001:2::1", true)).toBe(true);
  });

  test("parseDohJsonAnswer drops malformed A/AAAA strings", async () => {
    const { parseDohJsonAnswer } = await import("../dns/doh");
    const ans = parseDohJsonAnswer(
      {
        Status: 0,
        Question: [{ name: "iana.org.", type: 1 }],
        Answer: [
          { name: "iana.org.", type: 1, data: "not-an-ip" },
          { name: "iana.org.", type: 1, data: "192.0.43.8" },
        ],
      },
      "iana.org",
      1,
    );
    expect(ans.ips).toEqual(["192.0.43.8"]);
  });

  test("countCompletedProviders ignores incomplete score_status when provided", async () => {
    const { countCompletedProviders } = await import("../cli/snapshotGate");
    const count = countCompletedProviders(
      [
        { provider_key: "a", status: "complete", score_status: "complete", sample_set_id: "ss-1" },
        { provider_key: "b", status: "complete", score_status: "partial", sample_set_id: "ss-1" },
        { provider_key: "c", status: "complete", score_status: "incomplete", sample_set_id: "ss-1" },
      ],
      "ss-1",
      new Set(["a", "b", "c"]),
    );
    expect(count).toBe(2);
  });

  test("pruneRunsToRetention with safeguardKeys lets retired providers age out while keeping active ones", () => {
    const now = Date.parse("2026-12-29T00:00:00Z");
    const runs = [
      { provider_key: "active-stale", created_at: "2026-10-01T00:00:00Z" },
      { provider_key: "retired-stale", created_at: "2026-10-01T00:00:00Z" },
      { provider_key: "retired-recent", created_at: "2026-12-20T00:00:00Z" },
    ];
    const pruned = pruneRunsToRetention(runs, now, new Set(["active-stale"]));
    expect(pruned.map((r) => r.provider_key)).toEqual(["active-stale", "retired-recent"]);
  });

  test("checkPostCsrf normalizes default :443 port under X-Forwarded-Proto: https", () => {
    const prev = process.env.DNS_TEST_TRUST_PROXY;
    process.env.DNS_TEST_TRUST_PROXY = "1";
    try {
      const req = new Request("http://example.com:443/api/actions/listRuns", {
        method: "POST",
        headers: {
          origin: "https://example.com",
          "x-forwarded-proto": "https",
          "content-type": "application/json",
        },
        body: "{}",
      });
      expect(checkPostCsrf(req)).toBeNull();
    } finally {
      if (prev === undefined) delete process.env.DNS_TEST_TRUST_PROXY;
      else process.env.DNS_TEST_TRUST_PROXY = prev;
    }
  });

  test("doh-proxy readCapped rejects with BodyTimeoutError and cancels stalled stream", async () => {
    const { readCapped, BodyTimeoutError } = await import("../../../workers/doh-proxy.js");
    let cancelled = false;
    const stalled = new ReadableStream<Uint8Array>({
      pull() {
        return new Promise(() => {});
      },
      cancel() {
        cancelled = true;
      },
    });
    await expect(readCapped(stalled, 1024, 30)).rejects.toBeInstanceOf(BodyTimeoutError);
    expect(cancelled).toBe(true);
  });

  test("fetchReservoirSampleWithFallback falls back on errors and empty feeds", async () => {
    const { fetchReservoirSampleWithFallback } = await import("../samples/store");
    const calls: string[] = [];
    const res = await fetchReservoirSampleWithFallback(
      ["https://primary.example/404", "https://mirror1.example/empty", "https://mirror2.example/ok"],
      "domains",
      5,
      1024,
      async (url) => {
        calls.push(url);
        if (url.endsWith("/404")) throw new Error("feed HTTP 404");
        if (url.endsWith("/empty")) return { domains: [], rawSeen: 0 };
        return { domains: ["a.example", "b.example"], rawSeen: 2 };
      },
    );
    expect(calls).toEqual([
      "https://primary.example/404",
      "https://mirror1.example/empty",
      "https://mirror2.example/ok",
    ]);
    expect(res).toEqual({
      domains: ["a.example", "b.example"],
      rawSeen: 2,
      url: "https://mirror2.example/ok",
    });

    await expect(
      fetchReservoirSampleWithFallback(
        ["https://primary.example/451", "https://mirror1.example/500"],
        "domains",
        5,
        1024,
        async (url) => {
          throw new Error(`fail ${url}`);
        },
      ),
    ).rejects.toThrow("https://primary.example/451: fail https://primary.example/451; https://mirror1.example/500: fail https://mirror1.example/500");

    // Exhausted budget skips remaining fallback mirrors instead of waiting indefinitely
    let budgetCalls = 0;
    await expect(
      fetchReservoirSampleWithFallback(
        ["https://primary.example/slow", "https://mirror1.example/skipped"],
        "domains",
        5,
        1024,
        async (url) => {
          budgetCalls++;
          throw new Error(`timeout ${url}`);
        },
        0,
      ),
    ).rejects.toThrow("budget exhausted");
    expect(budgetCalls).toBe(1);
  });

  test("checkPostCsrf ignores X-Forwarded-Proto when DNS_TEST_TRUST_PROXY is unset", () => {
    const prev = process.env.DNS_TEST_TRUST_PROXY;
    delete process.env.DNS_TEST_TRUST_PROXY;
    try {
      const req = new Request("http://localhost:3000/api/actions/deleteRun", {
        method: "POST",
        headers: {
          origin: "https://localhost:3000",
          "x-forwarded-proto": "https",
          "content-type": "application/json",
        },
        body: "{}",
      });
      expect(checkPostCsrf(req)).toContain("Origin mismatch");
    } finally {
      if (prev !== undefined) process.env.DNS_TEST_TRUST_PROXY = prev;
    }
  });

  test("resolveStaticDistFile works portably and rejects traversal / malformed encoding", async () => {
    const { resolveStaticDistFile } = await import("../index");
    const { resolve } = await import("node:path");
    const root = resolve("/tmp/dns-dist-test");
    const asset = resolveStaticDistFile(root, "/assets/main-abc12345.js");
    expect(asset).not.toBeNull();
    expect(asset!.posixPath).toBe("/assets/main-abc12345.js");
    expect(asset!.filePath).toBe(resolve(root, "assets", "main-abc12345.js"));
    expect(resolveStaticDistFile(root, "/")).toEqual({
      filePath: resolve(root, "index.html"),
      posixPath: "/",
    });
    expect(resolveStaticDistFile(root, "/%E0%A4%A")).toBeNull();
    expect(resolveStaticDistFile(root, "/assets/%00evil")).toBeNull();
    expect(resolveStaticDistFile(root, "/assets/../../etc/passwd")).toBeNull();
  });

  test("csvCell neutralizes leading-whitespace formulas and quotes CR", async () => {
    const { csvCell } = await import("../security/ssrf");
    expect(csvCell("  =CMD|'/C calc'!A0")).toBe("'  =CMD|'/C calc'!A0");
    expect(csvCell("line1\rline2")).toBe('"line1\rline2"');
  });

  test("server diffRuns includes correctness pass/fail diffs matching localRuns", async () => {
    const { initDatabase } = await import("../db");
    const { Actions } = await import("../actions");
    const schema = await import("../schema");
    const { db, sqlite } = initDatabase(":memory:");
    try {
      const insertRun = (detail: unknown) =>
        db
          .insert(schema.testRuns)
          .values({
            providerKey: "cloudflare",
            label: "Cloudflare",
            groupName: "unfiltered",
            dohUrl: "https://cloudflare-dns.com/dns-query",
            scope: "Control",
            sampleSetId: "ss-test",
            detailJson: JSON.stringify(detail),
          })
          .returning({ id: schema.testRuns.id })
          .get()!.id;
      const runA = insertRun({
        correctness: [
          { domain: "nx1.invalid", status: "nxdomain" },
          { domain: "nx2.invalid", status: "nxdomain" },
          { domain: "nx3.invalid", status: "hijacked" },
        ],
      });
      const runB = insertRun({
        correctness: [
          { domain: "nx1.invalid", status: "nxdomain" },
          { domain: "nx2.invalid", status: "hijacked" },
          { domain: "nx3.invalid", status: "hijacked" },
        ],
      });
      const diff = await Actions.diffRuns.handler(db, { runA, runB });
      const corr = diff.categories.find((c) => c.category === "correctness");
      expect(corr).toEqual({
        category: "correctness",
        only_a: ["nx2.invalid"],
        only_b: [],
        both_blocked: 1,
        both_allowed: 1,
      });
    } finally {
      sqlite.close();
    }
  });

  test("measureLatencySuite bails out early on dead endpoints while accounting all 23 probes", async () => {
    const { measureLatencySuite, LATENCY_PROBES_TOTAL } = await import("../runner/suites");
    let ticks = 0;
    const t0 = performance.now();
    // Closed loopback port fails fast; verifies 4-probe bailout instead of 23 timeouts.
    const res = await measureLatencySuite("https://127.0.0.1:1/dns-query", 80, () => ticks++);
    const elapsed = performance.now() - t0;
    expect(res.probes).toBe(LATENCY_PROBES_TOTAL);
    expect(res.probeFailures).toBe(LATENCY_PROBES_TOTAL);
    expect(res.cachedAnswered).toBe(0);
    expect(res.median).toBeNull();
    expect(ticks).toBe(LATENCY_PROBES_TOTAL);
    expect(elapsed).toBeLessThan(1500);
  });
});
