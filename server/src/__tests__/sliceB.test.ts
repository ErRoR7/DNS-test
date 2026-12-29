import { describe, expect, it } from "bun:test";
import { effectiveWaitMs, sampleRefreshRetryAllowed, snapshotDeadlineMs } from "../cli/snapshot";
import { DohError } from "../dns/doh";
import { sanitizeDnsError } from "../dns/dot";
import { fetchFeedWithSafeRedirects, validateFeedUrl } from "../samples/store";
import { ConnectionCap, RateLimiter, SECURITY_HEADERS } from "../security/httpGuard";
import { ClientError } from "../security/ssrf";

describe("Feed redirect SSRF validation", () => {
  const publicResolve = async () => ["93.184.216.34"];

  it("validateFeedUrl: https/public ok with pinned IPs; everything else refused", async () => {
    const ok = await validateFeedUrl("https://feeds.example.com/list.txt", publicResolve);
    expect(ok.hostname).toBe("feeds.example.com");
    expect(ok.pinnedIps).toEqual(["93.184.216.34"]);

    // Public IP literal: allowed, nothing to pin.
    const literal = await validateFeedUrl("https://93.184.216.34/list.txt", publicResolve);
    expect(literal.pinnedIps).toEqual([]);

    await expect(validateFeedUrl("http://feeds.example.com/list.txt", publicResolve)).rejects.toThrow(/non-https/);
    await expect(validateFeedUrl("https://user:pass@feeds.example.com/list.txt", publicResolve)).rejects.toThrow(
      /credentials/,
    );
    await expect(validateFeedUrl("https://feeds.example.com:8443/list.txt", publicResolve)).rejects.toThrow(/port/);
    await expect(validateFeedUrl("https://feeds.internal/list.txt", publicResolve)).rejects.toThrow(/validation failed/);
    await expect(validateFeedUrl("https://localhost/list.txt", publicResolve)).rejects.toThrow(/validation failed/);
    // Literal private / metadata / loopback / CGNAT / IPv6-mapped targets.
    for (const host of ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "100.64.0.1", "[::1]", "[::ffff:127.0.0.1]", "[fe80::1]"]) {
      await expect(validateFeedUrl(`https://${host}/list.txt`, publicResolve)).rejects.toThrow(/refused/);
    }
    // Hostname resolving (even partly) to a private/metadata address.
    await expect(
      validateFeedUrl("https://feeds.example.com/list.txt", async () => ["93.184.216.34", "169.254.169.254"]),
    ).rejects.toThrow(/validation failed/);
    await expect(
      validateFeedUrl("https://feeds.example.com/list.txt", async () => ["10.1.2.3"]),
    ).rejects.toThrow(/validation failed/);
    await expect(
      validateFeedUrl("https://feeds.example.com/list.txt", async () => {
        throw new Error("NXDOMAIN");
      }),
    ).rejects.toThrow(/validation failed/);
    // CGNAT / benchmarking resolved answers are refused for feeds too.
    for (const ip of ["100.64.0.1", "198.18.0.1"]) {
      await expect(validateFeedUrl("https://feeds.example.com/list.txt", async () => [ip])).rejects.toThrow(
        /validation failed/,
      );
    }
  });

  it("every redirect hop is re-validated: bounce to metadata/private/non-443 refused, fetch never called for it", async () => {
    const redirectTo = (location: string) => new Response(null, { status: 302, headers: { location } });
    for (const location of [
      "https://169.254.169.254/latest/meta-data/",
      "https://127.0.0.1/admin",
      "https://feeds.example.com:8443/list.txt",
      "https://evil.internal/list.txt",
    ]) {
      let calls = 0;
      const fetchFn = (async () => {
        calls++;
        return redirectTo(location);
      }) as unknown as typeof fetch;
      await expect(
        fetchFeedWithSafeRedirects("https://feeds.example.com/list.txt", {}, fetchFn, {
          resolveFn: publicResolve,
        }),
      ).rejects.toThrow();
      expect(calls).toBe(1); // the refused hop is never fetched
    }

    // Second hop hostname rebinding to a private address is refused too.
    let calls = 0;
    const fetchFn = (async () => {
      calls++;
      return redirectTo("https://cdn.example.net/list.txt");
    }) as unknown as typeof fetch;
    await expect(
      fetchFeedWithSafeRedirects("https://feeds.example.com/list.txt", {}, fetchFn, {
        resolveFn: async (host) => (host === "cdn.example.net" ? ["192.168.0.9"] : ["93.184.216.34"]),
      }),
    ).rejects.toThrow(/validation failed/);
    expect(calls).toBe(1);
  });

  it("fetch is pinned to the validated IP with original Host/SNI; next IP tried on network error", async () => {
    const seen: Array<{ url: string; host: string | null; serverName?: string }> = [];
    const fetchFn = (async (url: string, init?: RequestInit & { tls?: { serverName?: string } }) => {
      seen.push({ url, host: new Headers(init?.headers).get("host"), serverName: init?.tls?.serverName });
      if (url.includes("93.184.216.34")) throw new Error("connect ECONNREFUSED 93.184.216.34:443");
      return new Response("a.example.com\n", { status: 200 });
    }) as unknown as typeof fetch;
    const res = await fetchFeedWithSafeRedirects("https://feeds.example.com/list.txt", {}, fetchFn, {
      resolveFn: async () => ["93.184.216.34", "93.184.216.35"],
    });
    expect(res.status).toBe(200);
    expect(seen.map((x) => x.url)).toEqual([
      "https://93.184.216.34/list.txt",
      "https://93.184.216.35/list.txt",
    ]);
    expect(seen.every((x) => x.host === "feeds.example.com" && x.serverName === "feeds.example.com")).toBe(true);
  });
});

describe("Rate limiter hard cap (server)", () => {
  it("never exceeds maxKeys; LRU eviction resets only the evicted key", () => {
    const limiter = new RateLimiter(1, 60_000, 3);
    const t0 = 1_000_000;
    expect(limiter.check("a", t0).allowed).toBe(true);
    expect(limiter.check("b", t0 + 1).allowed).toBe(true);
    expect(limiter.check("c", t0 + 2).allowed).toBe(true);
    expect(limiter.size).toBe(3);
    // Touch a (denied, but activity) so b becomes least-recently-used.
    expect(limiter.check("a", t0 + 3).allowed).toBe(false);
    // Inserting d at capacity evicts b, not a or c.
    expect(limiter.check("d", t0 + 4).allowed).toBe(true);
    expect(limiter.size).toBe(3);
    expect(limiter.check("a", t0 + 5).allowed).toBe(false); // retained
    expect(limiter.check("c", t0 + 5).allowed).toBe(false); // retained
    expect(limiter.check("b", t0 + 6).allowed).toBe(true); // was evicted: fresh window
    expect(limiter.size).toBe(3);
    // Flood of distinct keys stays capped.
    for (let i = 0; i < 100; i++) limiter.check(`k${i}`, t0 + 10 + i);
    expect(limiter.size).toBe(3);
  });

  it("expired buckets are pruned before any LRU eviction", () => {
    const limiter = new RateLimiter(1, 1000, 2);
    expect(limiter.check("a", 0).allowed).toBe(true);
    expect(limiter.check("b", 900).allowed).toBe(true);
    // At t=1500, a is expired, b is live until 1900: inserting c prunes a, keeps b.
    expect(limiter.check("c", 1500).allowed).toBe(true);
    expect(limiter.check("b", 1501).allowed).toBe(false);
    expect(limiter.size).toBe(2);
  });
});

describe("CSP", () => {
  it("carries no stale Google Fonts or broad connect/worker allowances", () => {
    const csp = SECURITY_HEADERS["content-security-policy"] ?? "";
    expect(csp).not.toContain("fonts.googleapis.com");
    expect(csp).not.toContain("fonts.gstatic.com");
    expect(csp).not.toContain("worker-src");
    expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).toContain("font-src 'self';");
    expect(csp).toContain("connect-src 'self';");
  });
});

describe("SSE connection cap", () => {
  it("enforces per-key and global ceilings; release is idempotent", () => {
    const cap = new ConnectionCap(3, 2);
    const a1 = cap.tryAcquire("1.1.1.1");
    const a2 = cap.tryAcquire("1.1.1.1");
    expect(a1.allowed && a2.allowed).toBe(true);
    const a3 = cap.tryAcquire("1.1.1.1");
    expect(a3).toEqual({ allowed: false, scope: "per-key" });
    const b1 = cap.tryAcquire("2.2.2.2");
    expect(b1.allowed).toBe(true);
    const c1 = cap.tryAcquire("3.3.3.3");
    expect(c1).toEqual({ allowed: false, scope: "global" });
    expect(cap.size).toBe(3);
    if (a1.allowed) {
      a1.release();
      a1.release(); // idempotent: must not double-free a slot
    }
    expect(cap.size).toBe(2);
    expect(cap.tryAcquire("3.3.3.3").allowed).toBe(true);
    expect(cap.size).toBe(3);
  });
});

describe("Result-payload error sanitization", () => {
  it("keeps the category, drops hosts/IPs/internals", () => {
    const cases: Array<[unknown, string]> = [
      [new DohError("HTTP 503", { kind: "http", status: 503 }), "Endpoint returned HTTP 503."],
      [new DohError("request timed out after 4500ms", { kind: "timeout" }), "Request timed out."],
      [new DohError("HTTP 302 redirect (not followed)", { kind: "redirect", status: 302 }), "Endpoint redirected (redirects are not followed)."],
      [new DohError("DoH response exceeded 64KB cap", { kind: "oversize" }), "Endpoint response exceeded the size cap."],
      [new DohError("bad wire format at 10.0.0.9", { kind: "parse" }), "Endpoint returned an invalid DNS response."],
      [
        new DohError("Unable to connect to dns.internal.example:443 (10.0.0.9)", { kind: "network" }),
        "Endpoint query failed (network error).",
      ],
      [Object.assign(new Error("connect ECONNREFUSED 192.168.1.53:853"), { code: "ECONNREFUSED" }), "Connection refused by the endpoint."],
      [Object.assign(new Error("getaddrinfo ENOTFOUND secret.corp"), { code: "ENOTFOUND" }), "Could not resolve the endpoint host."],
      [Object.assign(new Error("certificate has expired for 10.0.0.9"), { code: "CERT_HAS_EXPIRED" }), "TLS certificate validation failed."],
      [new Error("TLS query timed out after 4500ms"), "Request timed out."],
      [new Error("Connection closed before complete DNS response"), "Connection closed before a complete DNS response."],
      [new Error("something entirely internal at /srv/app 172.16.0.4"), "Endpoint query failed (network error)."],
      ["raw string failure 10.0.0.9", "Endpoint query failed (network error)."],
    ];
    for (const [err, expected] of cases) {
      const out = sanitizeDnsError(err);
      expect(out).toBe(expected);
      expect(out).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
      expect(out).not.toContain("internal");
      expect(out).not.toContain("secret");
    }
  });

  it("ClientError passes through except the host-embedding resolve form", () => {
    expect(sanitizeDnsError(new ClientError("DoH endpoints must use https."))).toBe("DoH endpoints must use https.");
    expect(sanitizeDnsError(new ClientError("Could not resolve the endpoint host secret.corp."))).toBe(
      "Could not resolve the endpoint host.",
    );
  });
});

describe("Snapshot attempt budget", () => {
  it("deadline parsing, wait truncation, and refresh-retry gate", () => {
    expect(snapshotDeadlineMs(undefined)).toBeNull();
    expect(snapshotDeadlineMs("nonsense")).toBeNull();
    expect(snapshotDeadlineMs("0")).toBeNull();
    expect(snapshotDeadlineMs("12345")).toBe(12345);

    const now = 1_000_000;
    expect(effectiveWaitMs(now, null)).toBe(35 * 60 * 1000);
    expect(effectiveWaitMs(now, now + 60 * 60 * 1000)).toBe(35 * 60 * 1000); // cap wins
    expect(effectiveWaitMs(now, now + 5 * 60 * 1000)).toBe(5 * 60 * 1000); // deadline wins
    expect(effectiveWaitMs(now, now - 1000)).toBe(0);

    expect(sampleRefreshRetryAllowed(now, null)).toBe(true);
    expect(sampleRefreshRetryAllowed(now, now + 30 * 60 * 1000)).toBe(true);
    expect(sampleRefreshRetryAllowed(now, now + 5 * 60 * 1000)).toBe(false);
  });
});

describe("Worker proxy hardening", () => {
  it("rate limiter hard cap with LRU eviction", async () => {
    const worker = (await import("../../../workers/doh-proxy.js" as string)) as {
      createRateLimiter: (
        limit: number,
        windowMs: number,
        maxKeys?: number,
      ) => { check: (key: string, now?: number) => { allowed: boolean }; size: () => number };
    };
    const limiter = worker.createRateLimiter(1, 60_000, 3);
    expect(limiter.check("a", 0).allowed).toBe(true);
    expect(limiter.check("b", 1).allowed).toBe(true);
    expect(limiter.check("c", 2).allowed).toBe(true);
    expect(limiter.size()).toBe(3);
    expect(limiter.check("a", 3).allowed).toBe(false); // touch a; b is LRU
    expect(limiter.check("d", 4).allowed).toBe(true); // evicts b
    expect(limiter.size()).toBe(3);
    expect(limiter.check("a", 5).allowed).toBe(false);
    expect(limiter.check("b", 6).allowed).toBe(true); // evicted: fresh
    for (let i = 0; i < 100; i++) limiter.check(`k${i}`, 10 + i);
    expect(limiter.size()).toBe(3);
  });

  it("upstream timeout covers the body read, not just headers", async () => {
    const worker = (await import("../../../workers/doh-proxy.js" as string)) as {
      fetchUpstreamCapped: (
        fetchFn: typeof fetch,
        url: string,
        init: RequestInit,
        timeoutMs?: number,
        maxBytes?: number,
      ) => Promise<{ kind: string; status?: number; bytes?: Uint8Array }>;
    };

    // Headers arrive instantly; the body drips slower than the timeout.
    // The stream errors when the caller's signal aborts, like real fetch.
    const slowBodyFetch = (async (_url: string, init?: RequestInit) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const drip = setTimeout(() => {
            controller.enqueue(new TextEncoder().encode("late"));
            controller.close();
          }, 200);
          init?.signal?.addEventListener("abort", () => {
            clearTimeout(drip);
            controller.error(new Error("aborted"));
          });
        },
      });
      return new Response(stream, { status: 200, headers: { "content-type": "application/dns-message" } });
    }) as unknown as typeof fetch;
    const t0 = Date.now();
    const timedOut = await worker.fetchUpstreamCapped(slowBodyFetch, "https://dns.google/dns-query", {}, 30, 1024);
    expect(timedOut.kind).toBe("timeout");
    expect(Date.now() - t0).toBeLessThan(190); // did not wait for the drip

    // A body that completes inside the budget succeeds; redirect/oversize
    // are classified without following or buffering past the cap.
    const okFetch = (async () =>
      new Response("dns-bytes", { status: 200, headers: { "content-type": "application/dns-message" } })) as unknown as typeof fetch;
    const ok = await worker.fetchUpstreamCapped(okFetch, "https://dns.google/dns-query", {}, 1000, 1024);
    expect(ok.kind).toBe("ok");
    expect(ok.status).toBe(200);
    expect(new TextDecoder().decode(ok.bytes)).toBe("dns-bytes");

    const redirectFetch = (async () =>
      new Response(null, { status: 302, headers: { location: "https://evil.example/" } })) as unknown as typeof fetch;
    expect((await worker.fetchUpstreamCapped(redirectFetch, "https://dns.google/dns-query", {}, 1000, 1024)).kind).toBe(
      "redirect",
    );

    const bigFetch = (async () => new Response("x".repeat(2048), { status: 200 })) as unknown as typeof fetch;
    expect((await worker.fetchUpstreamCapped(bigFetch, "https://dns.google/dns-query", {}, 1000, 1024)).kind).toBe(
      "too-large",
    );
  });
});
