import type { DetailEntry, RunDetail } from "../../../shared/types";
import type { AppDb } from "../db";
import * as schema from "../schema";
import { scopeForKey, type ProviderDef } from "../data/catalog";
import { PROBE_DOMAIN } from "../../../shared/dnsWire";
import { dohQuery, hasRealA, isQuad9DohUrl } from "../dns/doh";
import {
  acquireLatencyLock,
  FastEngine,
  LEGACY_RUNNER,
  pooledDynamic,
  releaseLatencyLock,
  ThrottledAbortError,
  type RunnerConfig,
  type RunThrottleStats,
} from "../engine/pacer";
import { getSampleBuildsInFlight, sampleSetId, spreadSample, validateWithControls, type SampleSet } from "../samples/store";
import { checkRefusedCanary, computeScore, groupTrackFor, scoredErrorRate, SCORING_VERSION } from "../scoring/score";
import { ClientError, resolveSafeDohUrl } from "../security/ssrf";
import { probeProviderProtocols, sanitizeDnsError } from "../dns/dot";
import {
  aaaaSpotCheck,
  CORRECTNESS_PROBES_TOTAL,
  emptyCategoryResult,
  LATENCY_CACHED_NAMES,
  LATENCY_PROBES_TOTAL,
  measureLatencySuite,
  testBulkFast,
  testCategory,
  testCategoryFast,
  testCorrectness,
  testDnssec,
  type CategoryResult,
  type CorrectnessResult,
  type DnssecResult,
  type LatencyResult,
} from "./suites";

export type RunRow = typeof schema.testRuns.$inferSelect;

export interface RunTarget {
  def?: ProviderDef;
  dohUrl: string;
  /** Validated IPs for custom endpoints; executeRun re-resolves fresh anyway. */
  pinnedIps?: string[];
  label: string;
  groupName: string;
  isCustom: number;
  hostGroup: string;
}

export interface RunProgress {
  phase: string;
  done: number;
  total: number;
}

let activeRunExecutions = 0;

export function getActiveRunExecutions(): number {
  return activeRunExecutions;
}

const JOB_WALL_CLOCK_MS = 4 * 60 * 1000;
const JOB_WALL_CLOCK_FAST_MS = 8 * 60 * 1000;

export function normalizeDetail(raw: unknown): RunDetail {
  const empty: RunDetail = {
    ads: [],
    trackers: [],
    malware: [],
    malware_phish: [],
    malware_c2: [],
    adult: [],
    phishing: [],
    correctness: [],
    nrd: [],
    custom: [],
    overblock1: [],
    overblock2: [],
    cname: [],
    dnssec: [],
    aaaa: [],
  };
  if (!raw || typeof raw !== "object") return empty;
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(empty) as Array<keyof RunDetail>) {
    const val = obj[key];
    if (Array.isArray(val)) {
      empty[key] = val.filter((e): e is DetailEntry => !!e && typeof e === "object" && typeof (e as DetailEntry).domain === "string");
    }
  }
  return empty;
}

export async function churnNoteFor(sets: SampleSet[]): Promise<string | null> {
  try {
    const probe: string[] = [];
    for (const cat of ["malware", "phishing", "nrd"]) {
      const s = sets.find((x) => x.category === cat);
      if (s) probe.push(...spreadSample(s.domains, 15));
    }
    if (probe.length === 0) return null;
    const alive = await validateWithControls(probe);
    const died = probe.length - alive.length;
    if (died === 0) return null;
    return `Sample churn: ${died} of ${probe.length} re-checked malware/phishing/NRD domains no longer resolved on both controls by the end of this run — short-lived phishing/NRD domains die mid-pass; treat small score gaps cautiously.`;
  } catch {
    return null;
  }
}

export async function executeRun(
  db: AppDb,
  target: RunTarget,
  sets: SampleSet[],
  customDomains?: string[],
  onProgress?: (p: RunProgress) => void,
  config: RunnerConfig = LEGACY_RUNNER,
  onStats?: (s: RunThrottleStats) => void,
): Promise<RunRow> {
  activeRunExecutions++;
  try {
    return await executeRunInner(db, target, sets, customDomains, onProgress, config, onStats);
  } finally {
    activeRunExecutions--;
  }
}

async function executeRunInner(
  db: AppDb,
  target: RunTarget,
  sets: SampleSet[],
  customDomains?: string[],
  onProgress?: (p: RunProgress) => void,
  config: RunnerConfig = LEGACY_RUNNER,
  onStats?: (s: RunThrottleStats) => void,
): Promise<RunRow> {
  const { dohUrl } = target;
  const runStartedAt = Date.now();
  // Stored/queued custom providers are re-validated at use time and the
  // connection is pinned to the validated IPs (no check-then-fetch rebinding).
  const pinnedIps =
    target.isCustom === 1 ? (await resolveSafeDohUrl(dohUrl)).pinnedIps : undefined;

  const byCat = new Map(sets.map((s) => [s.category, s]));
  const sampleDate = byCat.get("malware")?.sourceDate ?? byCat.get("nrd")?.sourceDate ?? "";
  const setId = sampleSetId(sets);
  const runScope = scopeForKey(target.def?.key, target.isCustom === 1);
  const track = groupTrackFor(runScope, target.groupName);

  const size = (cat: string) => byCat.get(cat)?.domains.length ?? 0;
  let total =
    1 +
    size("ads") +
    size("trackers") +
    size("malware") +
    size("phishing") +
    size("adult") +
    size("nrd") +
    size("overblock1") +
    size("overblock2") +
    size("cname") +
    5 +
    6 +
    CORRECTNESS_PROBES_TOTAL +
    LATENCY_PROBES_TOTAL +
    // Unfiltered protocol probe (DoT check) counts as one progress step.
    (track === "unfiltered" && target.def ? 1 : 0) +
    (config.version === "fast" ? 3 : 0);
  let done = 0;
  let phase = "Checking endpoint";
  const wallClockMs = config.version === "fast" ? JOB_WALL_CLOCK_FAST_MS : JOB_WALL_CLOCK_MS;

  const checkWallClock = () => {
    if (Date.now() - runStartedAt > wallClockMs) {
      throw new Error(`Run exceeded the ${wallClockMs / 60000}-minute wall-clock cap and was aborted (endpoint too slow).`);
    }
  };
  const tick = () => {
    done++;
    onProgress?.({ phase, done, total });
  };
  const setPhase = (p: string) => {
    checkWallClock();
    phase = p;
    onProgress?.({ phase, done, total });
  };

  try {
    const probe = await dohQuery(dohUrl, PROBE_DOMAIN, "A", config.queryTimeoutMs, { pinnedIps });
    if (!hasRealA(probe)) {
      throw new ClientError(`Endpoint returned no real A record for ${PROBE_DOMAIN} — treating it as unreachable or not a DoH resolver.`);
    }
  } catch (e) {
    if (e instanceof Error && e.message.includes("no real A record")) throw e;
    const hint = isQuad9DohUrl(dohUrl)
      ? " Quad9's DoH service requires HTTP/2 and may reject HTTP/1.1 requests (HTTP 505 / connection reset)."
      : dohUrl.includes("dns4eu")
        ? " DNS4EU did not complete a TLS handshake from this server's network."
        : "";
    throw new ClientError(`Endpoint did not answer a DNS query: ${sanitizeDnsError(e)}${hint}`);
  }
  tick();

  let ads: CategoryResult;
  let trackers: CategoryResult;
  let malware: CategoryResult;
  let phishing: CategoryResult;
  let adult: CategoryResult;
  let correctness: CorrectnessResult;
  let nrd: CategoryResult;
  let tier1: CategoryResult;
  let tier2: CategoryResult;
  let cname: CategoryResult;
  let dnssec: DnssecResult;
  let aaaa: DetailEntry[];
  let custom: CategoryResult | null = null;
  let latency: LatencyResult;
  let engine: FastEngine | null = null;
  let latencyLockHeld = true;

  if (config.version === "fast") {
    engine = new FastEngine(dohUrl, config.bulk, config.queryTimeoutMs, pinnedIps);
    const eng = engine;
    const engineQuery = (name: string) => eng.query(name);

    setPhase("Warming up");
    for (const w of ["google.com", "example.org", "www.amazon.com"]) {
      try {
        await eng.query(w);
      } catch { /* best-effort */ }
      tick();
    }

    let canaryPrecision = await checkRefusedCanary(dohUrl, engineQuery);
    if (!canaryPrecision.alive) {
      canaryPrecision = await checkRefusedCanary(dohUrl, engineQuery);
    }
    setPhase("Overblocking check");
    tier1 = await testCategoryFast(eng, byCat.get("overblock1")?.domains ?? [], config.precisionConcurrency, canaryPrecision, tick, byCat.get("overblock1")?.sources, checkWallClock);
    tier2 = await testCategoryFast(eng, byCat.get("overblock2")?.domains ?? [], config.precisionConcurrency, canaryPrecision, tick, byCat.get("overblock2")?.sources, checkWallClock);
    setPhase("CNAME cloaking");
    cname = await testCategoryFast(eng, byCat.get("cname")?.domains ?? [], config.fineConcurrency, canaryPrecision, tick, byCat.get("cname")?.sources, checkWallClock);
    setPhase("DNSSEC");
    dnssec = await testDnssec(dohUrl, tick, {
      queryFn: (name) => eng.query(name, "A", true),
      skipRetry: true, // FastEngine already handles transport retries
      poolFn: async (domains, fn) => {
        await pooledDynamic(
          domains,
          {
            maxInFlight: () => eng.pacer.maxInFlight(config.fineConcurrency),
            beforeDispatch: async () => {
              checkWallClock();
              await eng.pacer.acquire();
            },
          },
          async (d) => fn(d),
        );
      },
    });
    setPhase("IPv6 spot-check");
    aaaa = await aaaaSpotCheck(dohUrl, tick, (name, qtype) => eng.query(name, qtype));
    setPhase("Correctness (NXDOMAIN)");
    correctness = await testCorrectness(dohUrl, tick, {
      queryFn: (name) => eng.query(name, "A", true),
      skipRetry: true, // FastEngine already handles transport retries
      poolFn: async (domains, fn) => {
        await pooledDynamic(
          domains,
          {
            maxInFlight: () => eng.pacer.maxInFlight(config.fineConcurrency),
            beforeDispatch: async () => {
              checkWallClock();
              await eng.pacer.acquire();
            },
          },
          async (d) => fn(d),
        );
      },
    });

    // Adult + phishing are tested for EVERY provider (not just family /
    // threats): the unfiltered blocking-observed flag and cross-group
    // comparisons need the counts, and per-group scores stay comparable.
    setPhase("Blocking suites (ads · trackers · malware · phishing · adult · NRD)");
    const bulkCats: Array<{ cat: string; domains: string[]; sources?: Record<string, string> }> = [
      { cat: "ads", domains: byCat.get("ads")?.domains ?? [], sources: byCat.get("ads")?.sources },
      { cat: "trackers", domains: byCat.get("trackers")?.domains ?? [], sources: byCat.get("trackers")?.sources },
      { cat: "malware", domains: byCat.get("malware")?.domains ?? [], sources: byCat.get("malware")?.sources },
      { cat: "phishing", domains: byCat.get("phishing")?.domains ?? [], sources: byCat.get("phishing")?.sources },
      { cat: "adult", domains: byCat.get("adult")?.domains ?? [], sources: byCat.get("adult")?.sources },
      { cat: "nrd", domains: byCat.get("nrd")?.domains ?? [], sources: byCat.get("nrd")?.sources },
    ];
    if (customDomains && customDomains.length > 0) {
      const cleaned = [...new Set(customDomains.map((d) => d.toLowerCase().replace(/\.$/, "")))];
      const valid = await validateWithControls(cleaned);
      total += valid.length;
      onProgress?.({ phase, done, total });
      bulkCats.push({ cat: "custom", domains: valid });
    }
    let canaryBulk = await checkRefusedCanary(dohUrl, engineQuery);
    if (!canaryBulk.alive) {
      canaryBulk = await checkRefusedCanary(dohUrl, engineQuery);
    }
    const bulk = await testBulkFast(eng, bulkCats, config.bulk.concurrency, canaryBulk, tick, checkWallClock);
    ads = bulk.get("ads") ?? emptyCategoryResult();
    trackers = bulk.get("trackers") ?? emptyCategoryResult();
    malware = bulk.get("malware") ?? emptyCategoryResult();
    phishing = bulk.get("phishing") ?? emptyCategoryResult();
    adult = bulk.get("adult") ?? emptyCategoryResult();
    nrd = bulk.get("nrd") ?? emptyCategoryResult();
    custom = bulk.get("custom") ?? null;

    setPhase("Latency (connect · cached · warm · uncached)");
    latencyLockHeld = await acquireLatencyLock(eng.pacer.owner, 15000);
    try {
      latency = await measureLatencySuite(dohUrl, config.queryTimeoutMs, tick, pinnedIps);
    } finally {
      if (latencyLockHeld) releaseLatencyLock(eng.pacer.owner);
    }
  } else {
    setPhase("Ads");
    ads = await testCategory(dohUrl, byCat.get("ads")?.domains ?? [], tick, byCat.get("ads")?.sources, pinnedIps);
    setPhase("Trackers");
    trackers = await testCategory(dohUrl, byCat.get("trackers")?.domains ?? [], tick, byCat.get("trackers")?.sources, pinnedIps);
    setPhase("Malware");
    malware = await testCategory(dohUrl, byCat.get("malware")?.domains ?? [], tick, byCat.get("malware")?.sources, pinnedIps);
    setPhase("Phishing");
    phishing = await testCategory(dohUrl, byCat.get("phishing")?.domains ?? [], tick, byCat.get("phishing")?.sources, pinnedIps);
    setPhase("Adult content");
    adult = await testCategory(dohUrl, byCat.get("adult")?.domains ?? [], tick, byCat.get("adult")?.sources, pinnedIps);
    setPhase("Newly registered");
    nrd = await testCategory(dohUrl, byCat.get("nrd")?.domains ?? [], tick, byCat.get("nrd")?.sources, pinnedIps);
    setPhase("Overblocking check");
    tier1 = await testCategory(dohUrl, byCat.get("overblock1")?.domains ?? [], tick, byCat.get("overblock1")?.sources, pinnedIps);
    tier2 = await testCategory(dohUrl, byCat.get("overblock2")?.domains ?? [], tick, byCat.get("overblock2")?.sources, pinnedIps);
    setPhase("CNAME cloaking");
    cname = await testCategory(dohUrl, byCat.get("cname")?.domains ?? [], tick, byCat.get("cname")?.sources, pinnedIps);
    setPhase("DNSSEC");
    dnssec = await testDnssec(dohUrl, tick, { pinnedIps });
    setPhase("IPv6 spot-check");
    aaaa = await aaaaSpotCheck(dohUrl, tick, undefined, pinnedIps);
    setPhase("Correctness (NXDOMAIN)");
    correctness = await testCorrectness(dohUrl, tick, { pinnedIps });

    if (customDomains && customDomains.length > 0) {
      setPhase("Custom domains");
      const cleaned = [...new Set(customDomains.map((d) => d.toLowerCase().replace(/\.$/, "")))];
      const valid = await validateWithControls(cleaned);
      total += valid.length;
      onProgress?.({ phase, done, total });
      custom = await testCategory(dohUrl, valid, tick, undefined, pinnedIps);
    }

    setPhase("Latency (connect · cached · warm · uncached)");
    latency = await measureLatencySuite(dohUrl, config.queryTimeoutMs, tick, pinnedIps);
  }

  const loadReasons: string[] = [];
  if (config.version === "legacy" && activeRunExecutions > 1) loadReasons.push("another test was running at the same time");
  if (config.version === "fast" && !latencyLockHeld) {
    loadReasons.push("the latency quiet lock could not be held — the other test worker kept dispatching queries");
  }
  if (getSampleBuildsInFlight() > 0) loadReasons.push("the domain sample sets were being rebuilt");
  if (
    latency.median !== null &&
    latency.min !== null &&
    latency.min > 0 &&
    latency.median >= 250 &&
    latency.median > 5 * latency.min
  ) {
    loadReasons.push(`timings were wildly inconsistent (min ${latency.min} ms vs median ${latency.median} ms)`);
  }
  if (latency.cachedAnswered < LATENCY_CACHED_NAMES.length / 2) {
    loadReasons.push(
      `only ${latency.cachedAnswered} of ${LATENCY_CACHED_NAMES.length} cached latency probes answered (${latency.probeFailures} of ${latency.probes} failed)`,
    );
  }
  const latencyUnreliable = loadReasons.length > 0;
  const latencyReason = latencyUnreliable ? loadReasons.join("; ") : null;

  const allBlockingCats = [ads, trackers, malware, phishing, adult, nrd, tier1, tier2];
  // Only score-relevant categories feed each track's errorRate so unscored
  // suites (e.g. adult/phishing on privacy) do not penalize the track.
  const scoredCats =
    track === "family"
      ? [ads, trackers, malware, adult, tier1, tier2]
      : track === "threats"
        ? [malware, phishing, nrd, ads, trackers, tier1, tier2]
        : track === "unfiltered"
          ? [tier1, tier2]
          : [ads, trackers, malware, nrd, tier1, tier2];
  const totalQueries = total;
  // Scored error rate excludes latency/DNSSEC/correctness probes (they
  // diluted blocking errors; each is scored on its own component).
  const errorRate = scoredErrorRate(scoredCats);
  const totalErrors =
    allBlockingCats.reduce((s, c) => s + c.errors, 0) +
    latency.errors +
    dnssec.errors +
    correctness.errors +
    cname.errors +
    (custom?.errors ?? 0);

  if (engine) {
    const stats = engine.pacer.stats();
    onStats?.(stats);
    if (stats.finalQueries > 0 && stats.unrecovered429 / stats.finalQueries > 0.05) {
      throw new ThrottledAbortError(
        `THROTTLED_ABORT: ${stats.unrecovered429} of ${stats.finalQueries} queries ended in unrecovered rate-limit responses (${Math.round((stats.unrecovered429 / stats.finalQueries) * 1000) / 10}%) despite backoff — no score was published for this run.`,
        stats,
      );
    }
  }

  // Protocol support (unfiltered track only, to save time elsewhere):
  // DoH is proven by this run itself (5); DoT adds 5 when the protocol
  // probe answers. ECS and DoQ are not measured or scored.
  let protocolPoints: number | null = null;
  if (track === "unfiltered" && target.def) {
    setPhase("Protocol support (DoT)");
    try {
      const probes = await probeProviderProtocols(target.def, PROBE_DOMAIN, { protocols: ["dot"] });
      protocolPoints = 5 + (probes.some((pr) => pr.protocol === "dot" && pr.ok) ? 5 : 0);
    } catch {
      // DoH is proven by the run; an unconfirmed DoT earns 0 of its 5.
      protocolPoints = 5;
    }
    tick();
  }

  // Reliability = 1 − max(scored-suite error rate, latency probe failure
  // rate): whichever measurement saw more failures prices the component.
  const latencyFailureRate = latency.probes > 0 ? latency.probeFailures / latency.probes : 0;
  const reliabilityRate = 1 - Math.max(errorRate, latencyFailureRate);
  // Correctness scoring input (unfiltered) combines the NXDOMAIN suite
  // with Tier-1 resolutions: a correct resolver NXDOMAINs names that do
  // not exist AND resolves names that do. The stored correctness_*
  // columns keep the raw NXDOMAIN counts only (see insert below).
  const correctnessPassedInput = correctness.passed + (tier1.tested - tier1.blocked);
  const correctnessTestedInput = correctness.tested + tier1.tested;

  const scored = computeScore({
    // Catalog unfiltered providers are scored on the unfiltered track in
    // v5, not treated as unscored controls.
    isControl: false,
    track,
    scope: runScope,
    malwareBlocked: malware.blocked,
    malwareTested: malware.tested,
    adsBlocked: ads.blocked,
    adsTested: ads.tested,
    trackersBlocked: trackers.blocked,
    trackersTested: trackers.tested,
    nrdBlocked: nrd.blocked,
    nrdTested: nrd.tested,
    adultBlocked: adult.blocked,
    adultTested: adult.tested,
    phishingBlocked: phishing.blocked,
    phishingTested: phishing.tested,
    latencyMedianMs: latency.median,
    latencyP95Ms: latency.p95,
    latencyUnreliable,
    reliabilityRate,
    correctnessPassed: correctnessPassedInput,
    correctnessTested: correctnessTestedInput,
    correctnessNxdomainTested: correctness.tested,
    protocolPoints,
    tier1Blocked: tier1.blocked,
    tier2Blocked: tier2.blocked,
    overblockTested: tier1.tested + tier2.tested,
    dnssecPoints: dnssec.points,
    dnssecProbes: dnssec.probes,
    errorRate,
  });

  const detail: RunDetail = {
    ads: ads.detail,
    trackers: trackers.detail,
    malware: malware.detail,
    // Legacy split fields mirror the v5 categories: malware_phish is the
    // phishing detail, malware_c2 is the malware detail.
    malware_phish: phishing.detail,
    malware_c2: malware.detail,
    adult: adult.detail,
    phishing: phishing.detail,
    correctness: correctness.detail,
    nrd: nrd.detail,
    custom: custom?.detail ?? [],
    overblock1: tier1.detail,
    overblock2: tier2.detail,
    cname: cname.detail,
    dnssec: dnssec.detail,
    aaaa,
  };

  const inserted = await db
    .insert(schema.testRuns)
    .values({
      providerKey: target.def?.key ?? `custom:${dohUrl}`,
      label: target.label,
      groupName: target.groupName,
      dohUrl,
      isCustom: target.isCustom,
      isBaseline: 0,
      latencyMedianMs: latency.median,
      latencyMinMs: latency.min,
      latencyP95Ms: latency.p95,
      latencyUncachedMedianMs: latency.uncachedMedian,
      latencyUncachedP95Ms: latency.uncachedP95,
      latencyConnectMs: latency.connectMs,
      latencyP90Ms: latency.p90,
      latencyWarmMedianMs: latency.warmMedian,
      latencyPop: latency.pop,
      latencyProbeFailures: latency.probeFailures,
      latencyUnreliable: latencyUnreliable ? 1 : 0,
      latencyNote: latencyReason,
      adsBlocked: ads.blocked,
      adsTested: ads.tested,
      trackersBlocked: trackers.blocked,
      trackersTested: trackers.tested,
      malwareBlocked: malware.blocked,
      malwareTested: malware.tested,
      nrdBlocked: nrd.blocked,
      nrdTested: nrd.tested,
      adultBlocked: adult.blocked,
      adultTested: adult.tested,
      phishingBlocked: phishing.blocked,
      phishingTested: phishing.tested,
      // Raw NXDOMAIN suite counts; scoring input folded in Tier-1 resolves.
      correctnessPassed: correctness.passed,
      correctnessTested: correctness.tested,
      protocolPoints,
      tier1Blocked: tier1.blocked,
      tier1Tested: tier1.tested,
      tier2Blocked: tier2.blocked,
      tier2Tested: tier2.tested,
      tier1Errors: tier1.errors,
      tier2Errors: tier2.errors,
      dnssecPass: dnssec.points === null ? null : dnssec.pass ? 1 : 0,
      dnssecLevel: dnssec.points === null ? null : dnssec.level,
      scoringVersion: SCORING_VERSION,
      runnerConfigVersion: config.version,
      throttleRetries: engine?.pacer.throttleRetries ?? 0,
      cnameBlocked: cname.tested > 0 ? cname.blocked : null,
      cnameTested: cname.tested > 0 ? cname.tested : null,
      errorRate: Math.round(errorRate * 10000) / 10000,
      errorCount: totalErrors,
      totalQueries,
      score: scored.score,
      securityScore: scored.security,
      privacyScore: scored.privacy,
      performanceScore: scored.performance,
      band: scored.band,
      scope: runScope,
      scoreStatus: scored.status,
      // Persist the scoring caveats with the run (partial reasons, Family
      // scope) instead of dropping them after computing the status.
      scoreFlags: JSON.stringify(scored.flags),
      customBlocked: custom ? custom.blocked : null,
      customTested: custom ? custom.tested : null,
      sampleDate,
      sampleSetId: setId,
      detailJson: JSON.stringify(detail),
      status: scored.status === "unreliable" ? "unreliable" : "complete",
      error: null,
    })
    .returning();

  const row = inserted[0];
  if (!row) throw new Error("executeRun: insert returned no rows");
  return row;
}
