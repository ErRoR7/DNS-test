import type { DetailEntry } from "../../../shared/types";
import { DNSSEC_INVALID, DNSSEC_VALID } from "../data/catalog";
import { dohJsonGet, dohPost, dohQuery, hasRealA, isSinkhole, shouldFallbackToJsonGet } from "../dns/doh";
import { QTYPE, type DnsAnswer } from "../dns/wire";
import { FastEngine, pooled, pooledDynamic, shuffle, sleep } from "../engine/pacer";
import { checkRefusedCanary, classify, dnssecLevelFromProbes, dnssecPointsFromProbes, type CanaryResult, type DnssecProbeCounts } from "../scoring/score";

export interface CategoryResult {
  blocked: number;
  tested: number;
  errors: number;
  total: number;
  detail: DetailEntry[];
}

export function emptyCategoryResult(): CategoryResult {
  return { blocked: 0, tested: 0, errors: 0, total: 0, detail: [] };
}

export async function testCategory(
  dohUrl: string,
  domains: string[],
  onTick?: () => void,
  sources?: Record<string, string>,
  pinnedIps?: string[],
): Promise<CategoryResult> {
  if (domains.length === 0) return emptyCategoryResult();
  const canary = await checkRefusedCanary(dohUrl, (name) =>
    dohQuery(dohUrl, name, "A", undefined, { pinnedIps }),
  );
  const detail = await pooled(domains, 5, async (domain): Promise<DetailEntry> => {
    const src = sources?.[domain];
    try {
      const ans = await dohQuery(dohUrl, domain, "A", undefined, { pinnedIps });
      const status = classify(ans, canary.alive);
      return {
        domain,
        status,
        rcode: ans.rcode,
        ede: ans.ede,
        ips: ans.ips,
        ...(src ? { source: src } : {}),
        ...(ans.rcode === 5 ? { canaryRcode: canary.rcode } : {}),
      };
    } catch {
      return { domain, status: "error", ...(src ? { source: src } : {}) };
    } finally {
      onTick?.();
    }
  });
  const errors = detail.filter((d) => d.status === "error").length;
  const blocked = detail.filter((d) => d.status === "blocked").length;
  return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
}

async function classifyWithRcodeRetry(
  engine: FastEngine,
  domain: string,
  canary: CanaryResult,
  source?: string,
  skipInitialAcquire = false,
): Promise<DetailEntry> {
  let ans: DnsAnswer;
  try {
    ans = await engine.query(domain, "A", skipInitialAcquire);
  } catch {
    return { domain, status: "error", ...(source ? { source } : {}) };
  }
  let status = classify(ans, canary.alive);
  if (status === "error" && (ans.rcode === 2 || ans.rcode === 5)) {
    await sleep(500);
    // Undo the prior attempt's finalQueries increment so this domain counts once.
    if (engine.pacer.finalQueries > 0) engine.pacer.finalQueries--;
    try {
      ans = await engine.query(domain, "A", false);
      status = classify(ans, canary.alive);
    } catch {
      return { domain, status: "error", ...(source ? { source } : {}) };
    }
  }
  return {
    domain,
    status,
    rcode: ans.rcode,
    ede: ans.ede,
    ips: ans.ips,
    ...(source ? { source } : {}),
    ...(ans.rcode === 5 ? { canaryRcode: canary.rcode } : {}),
  };
}

export async function testCategoryFast(
  engine: FastEngine,
  domains: string[],
  tierCap: number,
  canary: CanaryResult,
  onTick?: () => void,
  sources?: Record<string, string>,
  checkWallClock?: () => void,
): Promise<CategoryResult> {
  if (domains.length === 0) return emptyCategoryResult();
  const detail = await pooledDynamic(
    domains,
    {
      maxInFlight: () => engine.pacer.maxInFlight(tierCap),
      beforeDispatch: async () => {
        checkWallClock?.();
        await engine.pacer.acquire();
      },
    },
    async (domain) => {
      try {
        return await classifyWithRcodeRetry(engine, domain, canary, sources?.[domain], true);
      } finally {
        onTick?.();
      }
    },
  );
  const errors = detail.filter((d) => d.status === "error").length;
  const blocked = detail.filter((d) => d.status === "blocked").length;
  return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
}

export async function testBulkFast(
  engine: FastEngine,
  categories: Array<{ cat: string; domains: string[]; sources?: Record<string, string> }>,
  tierCap: number,
  canary: CanaryResult,
  onTick?: () => void,
  checkWallClock?: () => void,
): Promise<Map<string, CategoryResult>> {
  const flat: Array<{ cat: string; domain: string; source?: string }> = [];
  for (const c of categories) {
    for (const d of c.domains) {
      flat.push({ cat: c.cat, domain: d, source: c.sources?.[d] });
    }
  }
  const shuffled = shuffle(flat);
  const results = await pooledDynamic(
    shuffled,
    {
      maxInFlight: () => engine.pacer.maxInFlight(tierCap),
      beforeDispatch: async () => {
        checkWallClock?.();
        await engine.pacer.acquire();
      },
    },
    async (item) => {
      try {
        const entry = await classifyWithRcodeRetry(engine, item.domain, canary, item.source, true);
        return { cat: item.cat, entry };
      } finally {
        onTick?.();
      }
    },
  );

  const byCat = new Map<string, DetailEntry[]>();
  for (const c of categories) byCat.set(c.cat, []);
  for (const r of results) {
    const arr = byCat.get(r.cat);
    if (arr) arr.push(r.entry);
  }

  const out = new Map<string, CategoryResult>();
  for (const [cat, detail] of byCat) {
    const errors = detail.filter((d) => d.status === "error").length;
    const blocked = detail.filter((d) => d.status === "blocked").length;
    out.set(cat, { blocked, tested: detail.length - errors, errors, total: detail.length, detail });
  }
  return out;
}

export const LATENCY_CACHED_NAMES = [
  "google.com",
  "youtube.com",
  "facebook.com",
  "amazon.com",
  "netflix.com",
  "wikipedia.org",
  "github.com",
  "cloudflare.com",
];

const LATENCY_UNCACHED_ZONES = ["ietf.org", "w3.org", "mozilla.org", "apache.org", "kernel.org", "debian.org"];
export const LATENCY_PROBES_TOTAL = 23; // 1 connect + 8 cached + 8 warm repeat + 6 uncached

function randomLabel(): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let s = "nx-";
  for (let i = 0; i < 16; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return s;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 1) return sorted[0]!;
  const idx = p * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  return sorted[lo]! * (1 - frac) + sorted[hi]! * frac;
}

export function latencyStats(times: number[]): {
  median: number | null;
  min: number | null;
  p90: number | null;
  p95: number | null;
} {
  if (times.length === 0) return { median: null, min: null, p90: null, p95: null };
  const sorted = [...times].sort((a, b) => a - b);
  const r1 = (v: number) => Math.round(v * 10) / 10;
  return {
    median: r1(percentile(sorted, 0.5)),
    min: r1(sorted[0]!),
    p90: r1(percentile(sorted, 0.9)),
    p95: r1(percentile(sorted, 0.95)),
  };
}

export interface LatencyResult {
  median: number | null;
  min: number | null;
  p95: number | null;
  p90: number | null;
  warmMedian: number | null;
  warmAnswered: number;
  connectMs: number | null;
  uncachedMedian: number | null;
  uncachedP95: number | null;
  pop: string | null;
  probeFailures: number;
  cachedAnswered: number;
  samples: number;
  probes: number;
  errors: number;
}

async function timedLatencyProbe(
  dohUrl: string,
  name: string,
  timeoutMs: number,
  opts?: { nsid?: boolean; freshConnection?: boolean; pinnedIps?: string[] },
): Promise<{ ans: DnsAnswer; ms: number }> {
  const t0 = performance.now();
  try {
    const ans = await dohPost(dohUrl, name, QTYPE.A, timeoutMs, opts);
    return { ans, ms: performance.now() - t0 };
  } catch (postErr) {
    if (!shouldFallbackToJsonGet(postErr)) throw postErr;
    // Re-time JSON fallback independently so failed POST time doesn't inflate RTT
    const t1 = performance.now();
    try {
      const ans = await dohJsonGet(dohUrl, name, QTYPE.A, timeoutMs, { pinnedIps: opts?.pinnedIps });
      return { ans, ms: performance.now() - t1 };
    } catch {
      throw postErr;
    }
  }
}

export async function measureLatencySuite(
  dohUrl: string,
  timeoutMs: number,
  onTick?: () => void,
  pinnedIps?: string[],
): Promise<LatencyResult> {
  let failures = 0;
  let pop: string | null = null;
  const notePop = (ans: DnsAnswer) => {
    if (pop === null && ans.nsid) pop = ans.nsid;
  };

  // 1 — cold connection setup: time a dedicated unpooled TCP+TLS+DoH request
  // directly (freshConnection: true forces agent: false on HTTP/1.1 and an
  // unpooled session on HTTP/2) so we measure the real handshake cost.
  let connectMs: number | null = null;
  {
    try {
      const { ans, ms } = await timedLatencyProbe(dohUrl, "google.com", timeoutMs, {
        freshConnection: true,
        nsid: true,
        pinnedIps,
      });
      connectMs = Math.round(ms * 10) / 10;
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
  }

  // 2 — cached lookups on the warm connection.
  // Bail out early if the endpoint is dead (cold connect + first 3 cached
  // probes all failed) so an unreachable host does not hold the global
  // latency quiet lock for ~92s (23 × 4s timeouts) and freeze every worker.
  const cachedTimes: number[] = [];
  let abortedDead = false;
  for (let idx = 0; idx < LATENCY_CACHED_NAMES.length; idx++) {
    const name = LATENCY_CACHED_NAMES[idx]!;
    try {
      const { ans, ms } = await timedLatencyProbe(dohUrl, name, timeoutMs, { nsid: true, pinnedIps });
      cachedTimes.push(ms);
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
    if (connectMs === null && cachedTimes.length === 0 && failures >= 4) {
      const remaining = (LATENCY_CACHED_NAMES.length - (idx + 1)) + LATENCY_CACHED_NAMES.length + 6;
      failures += remaining;
      for (let r = 0; r < remaining; r++) onTick?.();
      abortedDead = true;
      break;
    }
  }

  // 2b — warm repeat: same 8 names immediately after (pure cache-hit path).
  const warmTimes: number[] = [];
  if (!abortedDead) {
    for (const name of LATENCY_CACHED_NAMES) {
      try {
        const { ans, ms } = await timedLatencyProbe(dohUrl, name, timeoutMs, { nsid: true, pinnedIps });
        warmTimes.push(ms);
        notePop(ans);
      } catch {
        failures++;
      } finally {
        onTick?.();
      }
    }
  }

  // 3 — uncached lookups: fresh random nonexistent label per probe.
  const uncachedTimes: number[] = [];
  if (!abortedDead) {
    for (let i = 0; i < 6; i++) {
      const zone = LATENCY_UNCACHED_ZONES[i % LATENCY_UNCACHED_ZONES.length]!;
      const name = `${randomLabel()}.${zone}`;
      try {
        const { ans, ms } = await timedLatencyProbe(dohUrl, name, timeoutMs, { nsid: true, pinnedIps });
        uncachedTimes.push(ms);
        notePop(ans);
      } catch {
        failures++;
      } finally {
        onTick?.();
      }
    }
  }

  const cached = latencyStats(cachedTimes);
  const warm = latencyStats(warmTimes);
  const uncached = latencyStats(uncachedTimes);

  return {
    median: cached.median,
    min: cached.min,
    p95: cached.p95,
    p90: cached.p90,
    warmMedian: warm.median,
    warmAnswered: warmTimes.length,
    connectMs,
    uncachedMedian: uncached.median,
    uncachedP95: uncached.p95,
    pop,
    probeFailures: failures,
    cachedAnswered: cachedTimes.length,
    samples: cachedTimes.length,
    probes: LATENCY_PROBES_TOTAL,
    errors: failures,
  };
}

export interface DnssecResult {
  pass: boolean;
  level: "pass" | "partial" | "fail";
  /** Smoothed 0-10 (v4), or null when a probe side went unanswered. */
  points: number | null;
  probes: DnssecProbeCounts;
  detail: DetailEntry[];
  errors: number;
  total: number;
}

export async function testDnssec(
  dohUrl: string,
  onTick?: () => void,
  opts?: {
    queryFn?: (name: string) => Promise<DnsAnswer>;
    poolFn?: (domains: string[], fn: (d: string) => Promise<void>) => Promise<void>;
    skipRetry?: boolean;
    pinnedIps?: string[];
  },
): Promise<DnssecResult> {
  const baseQuery =
    opts?.queryFn ?? ((d: string) => dohQuery(dohUrl, d, "A", undefined, { pinnedIps: opts?.pinnedIps }));
  const detail: DetailEntry[] = [];
  let errors = 0;
  let validOk = 0;
  let invalidOk = 0;
  let validAnswered = 0;
  let invalidAnswered = 0;

  const queryOne = async (d: string): Promise<DnsAnswer> => {
    if (opts?.skipRetry) return baseQuery(d);
    try {
      return await baseQuery(d);
    } catch {
      return await baseQuery(d);
    }
  };

  const checkValid = async (d: string): Promise<void> => {
    try {
      const ans = await queryOne(d);
      validAnswered++;
      const ok = ans.rcode === 0 && hasRealA(ans);
      if (ok) validOk++;
      detail.push({
        domain: d,
        status: ok ? "resolved" : `rcode ${ans.rcode} ede=[${ans.ede.join(",")}] ips=[${ans.ips.slice(0, 3).join(",")}]`,
      });
    } catch {
      errors++;
      detail.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  };

  const checkInvalid = async (d: string): Promise<void> => {
    try {
      const ans = await queryOne(d);
      invalidAnswered++;
      const ok = ans.rcode === 2 && !ans.truncated && !ans.ede.includes(18);
      if (ok) invalidOk++;
      detail.push({
        domain: d,
        status: ok ? "SERVFAIL" : `rcode ${ans.rcode} ede=[${ans.ede.join(",")}] ips=[${ans.ips.slice(0, 3).join(",")}]`,
      });
    } catch {
      errors++;
      detail.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  };

  if (opts?.poolFn) {
    await opts.poolFn(DNSSEC_VALID, checkValid);
    await opts.poolFn(DNSSEC_INVALID, checkInvalid);
  } else {
    for (const d of DNSSEC_VALID) await checkValid(d);
    for (const d of DNSSEC_INVALID) await checkInvalid(d);
  }

  const total = DNSSEC_VALID.length + DNSSEC_INVALID.length;
  const probes: DnssecProbeCounts = {
    validPassed: validOk,
    validTotal: validAnswered,
    invalidPassed: invalidOk,
    invalidTotal: invalidAnswered,
  };
  const points = dnssecPointsFromProbes(probes);
  const level = dnssecLevelFromProbes(probes);
  return { pass: level === "pass", level, points, probes, detail, errors, total };
}

export async function aaaaSpotCheck(
  dohUrl: string,
  onTick?: () => void,
  queryFn?: (name: string, qtype: "AAAA") => Promise<DnsAnswer>,
  pinnedIps?: string[],
): Promise<DetailEntry[]> {
  const q =
    queryFn ?? ((name: string, qtype: "AAAA") => dohQuery(dohUrl, name, qtype, undefined, { pinnedIps }));
  const out: DetailEntry[] = [];
  // 3 legitimate domains (should resolve) + 3 ad/tracker domains (checks IPv6 filter parity)
  const targets = [
    "google.com",
    "facebook.com",
    "cloudflare.com",
    "ad.doubleclick.net",
    "www.google-analytics.com",
    "connect.facebook.net",
  ];
  for (const d of targets) {
    try {
      const ans = await q(d, "AAAA");
      if (ans.truncated || ans.ede.includes(18) || ans.rcode === 2) {
        out.push({ domain: d, status: "error", rcode: ans.rcode, ede: ans.ede, ips: ans.ips });
        continue;
      }
      const blocked =
        ans.rcode === 3 ||
        ans.rcode === 5 ||
        ans.ede.includes(15) ||
        ans.ede.includes(16) ||
        ans.ede.includes(17) ||
        (ans.rcode === 0 && ans.ips.length === 0) ||
        (ans.ips.length > 0 && ans.ips.every(isSinkhole));
      out.push({
        domain: d,
        status: blocked ? "blocked" : ans.ips.length > 0 ? "resolved" : `rcode ${ans.rcode}`,
        rcode: ans.rcode,
        ede: ans.ede,
        ips: ans.ips,
      });
    } catch {
      out.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  }
  return out;
}

export interface CorrectnessResult {
  /** NXDOMAIN probes answered correctly (rcode 3, no A records). */
  passed: number;
  /** Probes that got an answer (transport/protocol errors excluded). */
  tested: number;
  errors: number;
  total: number;
  detail: DetailEntry[];
}

/** Zones for the 10 NXDOMAIN correctness probes (random label under each). */
export const CORRECTNESS_ZONES = [
  "iana.org",
  "wikipedia.org",
  "w3.org",
  "mozilla.org",
  "iana.org",
  "wikipedia.org",
  "w3.org",
  "mozilla.org",
  "invalid",
  "invalid",
] as const;

export const CORRECTNESS_PROBES_TOTAL = CORRECTNESS_ZONES.length;

/**
 * NXDOMAIN correctness suite (v5, scored on the unfiltered track): a
 * correct resolver answers a random nonexistent label with NXDOMAIN and
 * no addresses. A records for a name that cannot exist = wildcard/hijack
 * (failed); any other answered rcode (NOERROR/NODATA, SERVFAIL, REFUSED)
 * is also a failure — it is an answer, not an error. Transport failures,
 * truncation, and EDE 18 (rate-limited) are errors and excluded from
 * `tested`, matching the blocking-suite classification.
 */
export async function testCorrectness(
  dohUrl: string,
  onTick?: () => void,
  opts?: {
    queryFn?: (name: string) => Promise<DnsAnswer>;
    poolFn?: (domains: string[], fn: (d: string) => Promise<void>) => Promise<void>;
    skipRetry?: boolean;
    pinnedIps?: string[];
  },
): Promise<CorrectnessResult> {
  const baseQuery =
    opts?.queryFn ?? ((d: string) => dohQuery(dohUrl, d, "A", undefined, { pinnedIps: opts?.pinnedIps }));
  const names = CORRECTNESS_ZONES.map((zone) => `${randomLabel()}.${zone}`);
  const detail: DetailEntry[] = [];
  let passed = 0;
  let tested = 0;
  let errors = 0;

  const queryOne = async (d: string): Promise<DnsAnswer> => {
    if (opts?.skipRetry) return baseQuery(d);
    try {
      return await baseQuery(d);
    } catch {
      return await baseQuery(d);
    }
  };

  const check = async (d: string): Promise<void> => {
    try {
      const ans = await queryOne(d);
      if (ans.truncated || ans.ede.includes(18)) {
        errors++;
        detail.push({ domain: d, status: "error", rcode: ans.rcode, ede: ans.ede, ips: ans.ips });
        return;
      }
      tested++;
      if (ans.rcode === 3 && ans.ips.length === 0) {
        passed++;
        detail.push({ domain: d, status: "nxdomain", rcode: ans.rcode, ede: ans.ede, ips: ans.ips });
      } else if (ans.ips.length > 0) {
        detail.push({ domain: d, status: "hijacked", rcode: ans.rcode, ede: ans.ede, ips: ans.ips });
      } else {
        detail.push({
          domain: d,
          status: `rcode ${ans.rcode} ede=[${ans.ede.join(",")}] ips=[${ans.ips.slice(0, 3).join(",")}]`,
          rcode: ans.rcode,
          ede: ans.ede,
          ips: ans.ips,
        });
      }
    } catch {
      errors++;
      detail.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  };

  if (opts?.poolFn) {
    await opts.poolFn(names, check);
  } else {
    for (const d of names) await check(d);
  }

  return { passed, tested, errors, total: names.length, detail };
}
