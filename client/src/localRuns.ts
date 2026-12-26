import { z } from "zod";
import {
  runSchema,
  type DiffCategory,
  type Run,
  type RunDetail,
} from "../../shared/types";
import {
  computeScore,
  SCORE_GATES_BROWSER,
  SCORE_GATES_QUICK,
  SCORING_VERSION,
  trackForScope,
} from "../../shared/scoring";

/**
 * Locally saved/imported runs (localStorage). Historical browser/My-DNS
 * runs and imported snapshot runs remain viewable here; no tests execute
 * in the browser anymore — catalog tests run via the daily GitHub
 * snapshot workflow. Storage keys are unchanged so existing local data
 * keeps loading.
 */
const LS_RUNS_KEY = "dns-test:browser-runs:v1";
const LS_DETAILS_KEY = "dns-test:browser-details:v1";

/* ------------------------------------------------------------------ */
/* LocalStorage persistence                                            */
/* ------------------------------------------------------------------ */

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, val: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch { /* quota exceeded */ }
}

export function getLocalRuns(): Run[] {
  return readJson<Run[]>(LS_RUNS_KEY, []);
}

export function getLocalRunDetail(runId: number): RunDetail | null {
  const map = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
  return map[String(runId)] ?? null;
}

export function deleteLocalRun(runId: number): void {
  const runs = getLocalRuns().filter((r) => r.id !== runId);
  writeJson(LS_RUNS_KEY, runs);
  const details = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
  delete details[String(runId)];
  writeJson(LS_DETAILS_KEY, details);
}

export function clearLocalRuns(): void {
  try {
    localStorage.removeItem(LS_RUNS_KEY);
    localStorage.removeItem(LS_DETAILS_KEY);
  } catch { /* ignore */ }
}




const countField = z.number().int().min(0).max(1_000_000);
const nullableNonNegative = z.number().min(0).max(600_000).nullable();

/**
 * Strict schema for imported runs. Imported JSON is untrusted input that lands
 * in localStorage and is rendered/sorted/averaged everywhere, so numerics must
 * be finite and in range, counts integral with blocked ≤ tested, and enum-ish
 * fields must be known values — a malformed file is rejected whole (no partial
 * silent import) with the offending run/field named.
 */
const importedRunSchema = runSchema
  .extend({
    id: z.number().int().positive(),
    provider_key: z.string().min(1).max(500),
    label: z.string().min(1).max(500),
    group_name: z.string().max(100),
    doh_url: z.string().max(2048),
    latency_unreliable: z.number().min(0).max(1).nullable(),
    latency_note: z.string().max(500).nullable(),
    latency_pop: z.string().max(100).nullable(),
    churn_note: z.string().max(2000).nullable(),
    runner_config_version: z.string().max(100),
    sample_set_id: z.string().max(200),
    error: z.string().max(2000).nullable(),
    latency_median_ms: nullableNonNegative,
    latency_min_ms: nullableNonNegative,
    latency_p95_ms: nullableNonNegative,
    latency_uncached_median_ms: nullableNonNegative,
    latency_uncached_p95_ms: nullableNonNegative,
    latency_connect_ms: nullableNonNegative,
    latency_p90_ms: nullableNonNegative,
    latency_warm_median_ms: nullableNonNegative,
    latency_probe_failures: countField.nullable(),
    ads_blocked: countField,
    ads_tested: countField,
    trackers_blocked: countField,
    trackers_tested: countField,
    malware_blocked: countField,
    malware_tested: countField,
    nrd_blocked: countField,
    nrd_tested: countField,
    tier1_blocked: countField,
    tier1_tested: countField,
    tier2_blocked: countField,
    tier2_tested: countField,
    tier1_errors: countField,
    tier2_errors: countField,
    dnssec_level: z.enum(["pass", "partial", "fail", "unknown"]).nullable(),
    scoring_version: z.number().int().min(1).max(1000),
    throttle_retries: countField,
    cname_blocked: countField.nullable(),
    cname_tested: countField.nullable(),
    error_rate: z.number().min(0).max(1).nullable(),
    score: z.number().min(0).max(100).nullable(),
    security_score: z.number().min(0).max(100).nullable(),
    privacy_score: z.number().min(0).max(100).nullable(),
    performance_score: z.number().min(0).max(100).nullable(),
    band: z.enum(["Excellent", "Strong", "Moderate", "Limited", "Minimal"]).nullable(),
    scope: z.enum(["All-in-One", "Ads & Trackers", "Security-Only", "Family", "Control"]),
    score_status: z.enum(["complete", "partial", "incomplete", "unreliable", "control", "high-overblock", "legacy"]),
    custom_blocked: countField.nullable(),
    custom_tested: countField.nullable(),
    sample_date: z.string().max(64).refine((s) => !Number.isNaN(Date.parse(s)), "not a valid date"),
    status: z.enum(["complete", "unreliable", "failed"]),
    created_at: z.string().max(64).refine((s) => !Number.isNaN(Date.parse(s)), "not a valid date"),
  })
  .superRefine((r, ctx) => {
    const pairs: Array<[string, number | null, number | null]> = [
      ["ads", r.ads_blocked, r.ads_tested],
      ["trackers", r.trackers_blocked, r.trackers_tested],
      ["malware", r.malware_blocked, r.malware_tested],
      ["nrd", r.nrd_blocked, r.nrd_tested],
      ["tier1", r.tier1_blocked, r.tier1_tested],
      ["tier2", r.tier2_blocked, r.tier2_tested],
      ["cname", r.cname_blocked, r.cname_tested],
      ["custom", r.custom_blocked, r.custom_tested],
    ];
    for (const [name, blocked, tested] of pairs) {
      if (blocked !== null && tested !== null && blocked > tested) {
        ctx.addIssue({ code: "custom", path: [`${name}_blocked`], message: `${name}_blocked (${blocked}) exceeds ${name}_tested (${tested})` });
      }
    }
  });

/**
 * Recompute an imported run's score from its counts with the shared v4
 * formula, overwriting whatever score/band/status the file claimed — an
 * imported file must not be able to assert a score its counts do not earn.
 * Gates follow the producing runner (browser/quick runs test fewer domains
 * and cap at partial, exactly as when they were produced). DNSSEC probe
 * counts are not stored on a run, so the stored level maps to the legacy
 * 10/5/0 points input; a partial-DNSSEC server run may therefore shift by
 * a few points on import. The run is relabeled to the current scoring
 * version because its score now is that formula's output.
 */
function recomputeImportedScore(run: Run): Run {
  const dnssecPoints =
    run.dnssec_level === "pass" ? 10 : run.dnssec_level === "partial" ? 5 : run.dnssec_level === "fail" ? 0 : null;
  const scored = computeScore({
    isControl: run.scope === "Control",
    track: trackForScope(run.scope),
    scope: run.scope,
    malwareBlocked: run.malware_blocked,
    malwareTested: run.malware_tested,
    adsBlocked: run.ads_blocked,
    adsTested: run.ads_tested,
    trackersBlocked: run.trackers_blocked,
    trackersTested: run.trackers_tested,
    nrdBlocked: run.nrd_blocked,
    nrdTested: run.nrd_tested,
    tier1Blocked: run.tier1_blocked,
    tier2Blocked: run.tier2_blocked,
    overblockTested: run.tier1_tested + run.tier2_tested,
    dnssecProbes: null,
    dnssecPoints,
    errorRate: run.error_rate ?? 0,
    gates:
      run.provider_key === "custom:my-current-dns"
        ? SCORE_GATES_QUICK
        : run.runner_config_version === "browser"
          ? SCORE_GATES_BROWSER
          : undefined,
  });
  return {
    ...run,
    score: scored.score,
    security_score: scored.security,
    privacy_score: scored.privacy,
    performance_score: scored.performance,
    band: scored.band,
    score_flags: scored.flags,
    score_status: scored.status,
    degraded: scored.degraded,
    scoring_version: SCORING_VERSION,
  };
}

/** Imports runs from an exported dns-runs.json array or a full data.json snapshot. */
export function importRunsLocally(rawText: string): number {
  if (rawText.length > 10_000_000) {
    throw new Error("Import failed: file exceeds the 10 MB import cap.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText) as unknown;
  } catch {
    throw new Error("Import failed: file is not valid JSON.");
  }
  let incoming: unknown[];
  if (Array.isArray(parsed)) {
    incoming = parsed;
  } else if (
    parsed &&
    typeof parsed === "object" &&
    Array.isArray((parsed as { listRuns?: { runs?: unknown[] } }).listRuns?.runs)
  ) {
    incoming = (parsed as { listRuns: { runs: unknown[] } }).listRuns.runs;
  } else {
    throw new Error("Expected a JSON array of runs or a data.json snapshot.");
  }
  if (incoming.length === 0) throw new Error("Import failed: no runs found in file.");
  if (incoming.length > 1000) throw new Error(`Import failed: ${incoming.length} runs exceeds the 1000-run import cap.`);
  const valid: Run[] = [];
  for (let i = 0; i < incoming.length; i++) {
    const res = importedRunSchema.safeParse(incoming[i]);
    if (!res.success) {
      const first = res.error.issues[0];
      const where = first?.path.length ? first.path.join(".") : "(run)";
      throw new Error(`Import failed: run #${i + 1} is malformed — ${where}: ${first?.message ?? "invalid"}. Nothing was imported.`);
    }
    valid.push(recomputeImportedScore(res.data));
  }
  const existing = getLocalRuns();
  const byId = new Map<number, Run>();
  for (const r of existing) byId.set(r.id, r);
  let added = 0;
  for (const r of valid) {
    if (!byId.has(r.id)) added++;
    byId.set(r.id, r);
  }
  const merged = [...byId.values()]
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 250);
  writeJson(LS_RUNS_KEY, merged);
  return added;
}

export function diffLocalRuns(
  runA: number,
  runB: number,
  allRuns: Run[],
): { sample_mismatch: boolean; sample_a: string; sample_b: string; categories: DiffCategory[] } {
  const aRow = allRuns.find((r) => r.id === runA);
  const bRow = allRuns.find((r) => r.id === runB);
  const aDetail = getLocalRunDetail(runA);
  const bDetail = getLocalRunDetail(runB);
  const cats: Array<keyof RunDetail> = ["ads", "trackers", "malware", "nrd", "overblock1", "overblock2", "cname", "custom"];
  const categories = cats.map((cat) => {
    const aMap = new Map((aDetail?.[cat] ?? []).map((e) => [e.domain, e.status]));
    const bMap = new Map((bDetail?.[cat] ?? []).map((e) => [e.domain, e.status]));
    const onlyA: string[] = [];
    const onlyB: string[] = [];
    let bothBlocked = 0;
    let bothAllowed = 0;
    for (const [domain, status] of aMap) {
      const bs = bMap.get(domain);
      if (status === "blocked" && bs !== "blocked") onlyA.push(domain);
      if (status === "blocked" && bs === "blocked") bothBlocked++;
      if (status === "allowed" && bs === "allowed") bothAllowed++;
    }
    for (const [domain, status] of bMap) {
      if (status === "blocked" && aMap.get(domain) !== "blocked") onlyB.push(domain);
    }
    return { category: cat, only_a: onlyA, only_b: onlyB, both_blocked: bothBlocked, both_allowed: bothAllowed };
  });
  return {
    sample_mismatch: (aRow?.sample_set_id ?? "") !== (bRow?.sample_set_id ?? ""),
    sample_a: aRow?.sample_set_id ?? "",
    sample_b: bRow?.sample_set_id ?? "",
    categories,
  };
}
