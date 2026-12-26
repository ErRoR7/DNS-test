import { computeScore, SCORE_GATES_BROWSER, SCORING_VERSION, type ScoreResult } from "./scoring";
import type { Run, RunDetail } from "./types";

/**
 * "Test my current DNS" — probe-through scoring.
 *
 * A browser cannot send DNS queries through the system resolver, but every
 * fetch it makes is resolved by that resolver. So we attempt HTTPS
 * connections (no-cors, no credentials, no referrer, body never read) to
 * sample domains and infer blocking from the outcome:
 *
 *   - fetch resolves (opaque response)  -> the name resolved and a server
 *     answered: ALLOWED.
 *   - fetch rejects before the timeout  -> DNS failure / connection refused
 *     / TLS failure: LIKELY BLOCKED. This is an inference, not proof — a
 *     dead host or broken TLS mimics a DNS block.
 *   - probe times out                   -> INCONCLUSIVE: excluded from the
 *     tested denominator, counted in the error rate.
 *
 * Known-good control domains (overblock tier 1) are probed first; if most
 * of them do not resolve, the connection itself is broken and the run
 * aborts as inconclusive instead of scoring a dead network as a perfect
 * filter. Scores use the same shared computeScore v4 as the leaderboard,
 * privacy track, with DNSSEC unmeasured (cannot be tested via fetch):
 * dnssecPoints null earns 0 of 10 and flags the run partial — never
 * renormalized away.
 */

export const PROBE_CATEGORIES = ["ads", "trackers", "malware", "nrd", "overblock1", "overblock2"] as const;
export type ProbeCategory = (typeof PROBE_CATEGORIES)[number];

/** Per-category probe caps; total ≤ 180 probes. */
export const PROBE_CAPS: Record<ProbeCategory, number> = {
  ads: 40,
  trackers: 40,
  malware: 40,
  nrd: 30,
  overblock1: 15,
  overblock2: 15,
};

export const PROBE_CONCURRENCY = 8;
export const PROBE_TIMEOUT_MS = 3000;
/** Known-good controls probed before anything else. */
export const PROBE_CONTROL_COUNT = 5;
/** At least this many controls must resolve or the run aborts. */
export const PROBE_CONTROL_MIN_OK = 3;

export type ProbeOutcome = "allowed" | "blocked" | "inconclusive";

export interface ProbeResult {
  category: ProbeCategory;
  domain: string;
  outcome: ProbeOutcome;
  ms: number;
}

export interface CategoryTally {
  blocked: number;
  /** Conclusive probes only (allowed + blocked). */
  tested: number;
  inconclusive: number;
}

export type ProbeTallies = Record<ProbeCategory, CategoryTally>;

export interface SampleCategoryInput {
  category: string;
  domains: Array<{ domain: string; source?: string | null } | string>;
}

export type ProbeFetch = (url: string, init: RequestInit) => Promise<unknown>;

/** Classify one settled probe. Pure — unit-tested with mock outcomes. */
export function classifyProbeOutcome(settled: { ok: boolean; timedOut: boolean }): ProbeOutcome {
  if (settled.timedOut) return "inconclusive";
  return settled.ok ? "allowed" : "blocked";
}

function shuffle<T>(items: T[], random: () => number): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [arr[i], arr[j]] = [arr[j] as T, arr[i] as T];
  }
  return arr;
}

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

/**
 * Pick the randomized, capped probe set from sample categories. Domains are
 * validated and deduped (sample data is pipeline output, but a hand-edited
 * data.json must not turn the probe into an arbitrary-URL fetcher).
 */
export function selectProbeDomains(
  categories: SampleCategoryInput[],
  random: () => number = Math.random,
): Record<ProbeCategory, string[]> {
  const byCat = new Map(categories.map((c) => [c.category, c.domains]));
  const out = {} as Record<ProbeCategory, string[]>;
  for (const cat of PROBE_CATEGORIES) {
    const raw = byCat.get(cat) ?? [];
    const seen = new Set<string>();
    const clean: string[] = [];
    for (const entry of raw) {
      const domain = (typeof entry === "string" ? entry : entry.domain).trim().toLowerCase().replace(/\.$/, "");
      if (!DOMAIN_RE.test(domain) || seen.has(domain)) continue;
      seen.add(domain);
      clean.push(domain);
    }
    out[cat] = shuffle(clean, random).slice(0, PROBE_CAPS[cat]);
  }
  return out;
}

async function probeOne(
  fetchFn: ProbeFetch,
  category: ProbeCategory,
  domain: string,
  timeoutMs: number,
): Promise<ProbeResult> {
  const started = Date.now();
  const ctrl = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
      reject(new Error("probe timeout"));
    }, timeoutMs);
  });
  let ok = false;
  try {
    const res = (await Promise.race([
      fetchFn(`https://${domain}/`, {
        method: "GET",
        mode: "no-cors",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        redirect: "manual",
        signal: ctrl.signal,
      }),
      timeout,
    ])) as { body?: { cancel?: () => Promise<void> } | null } | undefined;
    ok = true;
    // Headers are enough; never read the body of a sample domain.
    try {
      void res?.body?.cancel?.();
    } catch { /* ignore */ }
    ctrl.abort();
  } catch {
    ok = false;
  } finally {
    clearTimeout(timer);
  }
  return {
    category,
    domain,
    outcome: classifyProbeOutcome({ ok, timedOut }),
    ms: Date.now() - started,
  };
}

async function probePool(
  fetchFn: ProbeFetch,
  jobs: Array<{ category: ProbeCategory; domain: string }>,
  concurrency: number,
  timeoutMs: number,
  onProgress?: (done: number, total: number) => void,
  progressBase = 0,
  progressTotal?: number,
): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  let next = 0;
  let done = 0;
  const total = progressTotal ?? jobs.length;
  async function worker(): Promise<void> {
    while (next < jobs.length) {
      const job = jobs[next++] as { category: ProbeCategory; domain: string };
      results.push(await probeOne(fetchFn, job.category, job.domain, timeoutMs));
      done++;
      onProgress?.(progressBase + done, total);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, worker));
  return results;
}

export function tallyProbeResults(results: ProbeResult[]): ProbeTallies {
  const tallies = {} as ProbeTallies;
  for (const cat of PROBE_CATEGORIES) tallies[cat] = { blocked: 0, tested: 0, inconclusive: 0 };
  for (const r of results) {
    const t = tallies[r.category];
    if (r.outcome === "inconclusive") t.inconclusive++;
    else {
      t.tested++;
      if (r.outcome === "blocked") t.blocked++;
    }
  }
  return tallies;
}

export interface CurrentDnsProbeRun {
  status: "scored" | "inconclusive-controls" | "no-samples";
  results: ProbeResult[];
  tallies: ProbeTallies;
  scored: ScoreResult | null;
  errorRate: number;
  totalProbes: number;
}

export function scoreProbeTallies(tallies: ProbeTallies): { scored: ScoreResult; errorRate: number } {
  const scoredCats = [tallies.ads, tallies.trackers, tallies.malware, tallies.nrd];
  const total = scoredCats.reduce((s, t) => s + t.tested + t.inconclusive, 0);
  const errors = scoredCats.reduce((s, t) => s + t.inconclusive, 0);
  const errorRate = total > 0 ? errors / total : 0;
  const scored = computeScore({
    isControl: false,
    track: "privacy",
    scope: "All-in-One",
    adsBlocked: tallies.ads.blocked,
    adsTested: tallies.ads.tested,
    trackersBlocked: tallies.trackers.blocked,
    trackersTested: tallies.trackers.tested,
    malwareBlocked: tallies.malware.blocked,
    malwareTested: tallies.malware.tested,
    nrdBlocked: tallies.nrd.blocked,
    nrdTested: tallies.nrd.tested,
    tier1Blocked: tallies.overblock1.blocked,
    tier2Blocked: tallies.overblock2.blocked,
    overblockTested: tallies.overblock1.tested + tallies.overblock2.tested,
    dnssecProbes: null,
    dnssecPoints: null,
    errorRate,
    gates: SCORE_GATES_BROWSER,
  });
  return { scored, errorRate };
}

export async function runCurrentDnsProbe(
  categories: SampleCategoryInput[],
  opts: {
    fetchFn?: ProbeFetch;
    random?: () => number;
    concurrency?: number;
    timeoutMs?: number;
    onProgress?: (done: number, total: number) => void;
  } = {},
): Promise<CurrentDnsProbeRun> {
  const fetchFn = opts.fetchFn ?? ((url, init) => fetch(url, init));
  const concurrency = opts.concurrency ?? PROBE_CONCURRENCY;
  const timeoutMs = opts.timeoutMs ?? PROBE_TIMEOUT_MS;
  const selected = selectProbeDomains(categories, opts.random);
  const totalProbes = PROBE_CATEGORIES.reduce((s, c) => s + selected[c].length, 0);
  const emptyTallies = tallyProbeResults([]);
  if (selected.ads.length + selected.trackers.length + selected.malware.length === 0) {
    return { status: "no-samples", results: [], tallies: emptyTallies, scored: null, errorRate: 0, totalProbes: 0 };
  }

  // Controls first: known-good domains must mostly resolve, otherwise the
  // network/browser is broken and every failure would read as "blocked".
  const controls = selected.overblock1.slice(0, PROBE_CONTROL_COUNT);
  const controlResults = await probePool(
    fetchFn,
    controls.map((domain) => ({ category: "overblock1" as const, domain })),
    concurrency,
    timeoutMs,
    opts.onProgress,
    0,
    totalProbes,
  );
  const controlsOk = controlResults.filter((r) => r.outcome === "allowed").length;
  if (controls.length > 0 && controlsOk < Math.min(PROBE_CONTROL_MIN_OK, controls.length)) {
    return {
      status: "inconclusive-controls",
      results: controlResults,
      tallies: tallyProbeResults(controlResults),
      scored: null,
      errorRate: 0,
      totalProbes,
    };
  }

  const rest: Array<{ category: ProbeCategory; domain: string }> = [];
  for (const cat of PROBE_CATEGORIES) {
    const domains = cat === "overblock1" ? selected[cat].slice(controls.length) : selected[cat];
    for (const domain of domains) rest.push({ category: cat, domain });
  }
  const restResults = await probePool(
    fetchFn,
    shuffle(rest, opts.random ?? Math.random),
    concurrency,
    timeoutMs,
    opts.onProgress,
    controlResults.length,
    totalProbes,
  );
  const results = [...controlResults, ...restResults];
  const tallies = tallyProbeResults(results);
  const { scored, errorRate } = scoreProbeTallies(tallies);
  return { status: "scored", results, tallies, scored, errorRate, totalProbes };
}

/** Build a local-history Run row from a scored probe (schema-compatible). */
export function probeRunToLocalRun(
  run: CurrentDnsProbeRun,
  sampleSetId: string,
  now: Date = new Date(),
): { run: Run; detail: RunDetail } | null {
  if (run.status !== "scored" || !run.scored) return null;
  const t = run.tallies;
  const iso = now.toISOString();
  const localRun: Run = {
    id: now.getTime(),
    provider_key: "custom:my-current-dns",
    label: "My current DNS (browser probe)",
    group_name: "Browser probe",
    doh_url: "",
    is_custom: true,
    is_baseline: false,
    latency_median_ms: null,
    latency_min_ms: null,
    latency_p95_ms: null,
    latency_uncached_median_ms: null,
    latency_unreliable: null,
    latency_note: "Browser probe-through: fetch outcomes via current DNS, not DoH latency.",
    latency_uncached_p95_ms: null,
    latency_connect_ms: null,
    latency_p90_ms: null,
    latency_warm_median_ms: null,
    latency_pop: null,
    latency_probe_failures: null,
    ads_blocked: t.ads.blocked,
    ads_tested: t.ads.tested,
    trackers_blocked: t.trackers.blocked,
    trackers_tested: t.trackers.tested,
    malware_blocked: t.malware.blocked,
    malware_tested: t.malware.tested,
    nrd_blocked: t.nrd.blocked,
    nrd_tested: t.nrd.tested,
    tier1_blocked: t.overblock1.blocked,
    tier1_tested: t.overblock1.tested,
    tier2_blocked: t.overblock2.blocked,
    tier2_tested: t.overblock2.tested,
    tier1_errors: t.overblock1.inconclusive,
    tier2_errors: t.overblock2.inconclusive,
    churn_note:
      "Browser probe — not directly comparable: fetch failure is inferred as blocked (dead hosts/TLS failures mimic DNS blocks); DNSSEC unmeasured.",
    dnssec_pass: null,
    dnssec_level: "unknown",
    scoring_version: SCORING_VERSION,
    runner_config_version: "browser-probe",
    throttle_retries: 0,
    cname_blocked: null,
    cname_tested: null,
    error_rate: run.errorRate,
    score: run.scored.score,
    security_score: run.scored.security,
    privacy_score: run.scored.privacy,
    performance_score: run.scored.performance,
    band: run.scored.band,
    score_flags: [...run.scored.flags, "browser-probe", "dnssec-unmeasured"],
    scope: "All-in-One",
    score_status: run.scored.status,
    degraded: run.scored.degraded,
    custom_blocked: null,
    custom_tested: null,
    sample_date: iso.slice(0, 10),
    sample_set_id: sampleSetId || "browser-probe",
    status: "complete",
    error: null,
    created_at: iso,
  };
  const entries = (cat: ProbeCategory) =>
    run.results
      .filter((r) => r.category === cat)
      .map((r) => ({
        domain: r.domain,
        status: r.outcome === "inconclusive" ? "error" : r.outcome,
        source: `browser-probe ${r.ms}ms`,
      }));
  const detail: RunDetail = {
    ads: entries("ads"),
    trackers: entries("trackers"),
    malware: entries("malware"),
    malware_phish: [],
    malware_c2: [],
    nrd: entries("nrd"),
    custom: [],
    overblock1: entries("overblock1"),
    overblock2: entries("overblock2"),
    cname: [],
    dnssec: [],
    aaaa: [],
  };
  return { run: localRun, detail };
}
