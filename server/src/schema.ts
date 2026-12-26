import { integer, real, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

export const testRuns = sqliteTable("test_runs", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  providerKey: text("provider_key").notNull(),
  label: text("label").notNull(),
  groupName: text("group_name").notNull(),
  dohUrl: text("doh_url").notNull(),
  isCustom: integer("is_custom").notNull().default(0),
  isBaseline: integer("is_baseline").notNull().default(0),
  latencyMedianMs: real("latency_median_ms"),
  latencyMinMs: real("latency_min_ms"),
  latencyP95Ms: real("latency_p95_ms"),
  adsBlocked: integer("ads_blocked").notNull().default(0),
  adsTested: integer("ads_tested").notNull().default(0),
  trackersBlocked: integer("trackers_blocked").notNull().default(0),
  trackersTested: integer("trackers_tested").notNull().default(0),
  malwareBlocked: integer("malware_blocked").notNull().default(0),
  malwareTested: integer("malware_tested").notNull().default(0),
  nrdBlocked: integer("nrd_blocked").notNull().default(0),
  nrdTested: integer("nrd_tested").notNull().default(0),
  // v5 per-group components (migration 0012). Adult/phishing are tested for
  // every provider; correctness_* stores the raw NXDOMAIN suite only (the
  // scoring input folds in Tier-1 resolutions); protocol_points is the
  // unfiltered DoH 5 + DoT 5, null when not measured (all other tracks).
  adultBlocked: integer("adult_blocked").notNull().default(0),
  adultTested: integer("adult_tested").notNull().default(0),
  phishingBlocked: integer("phishing_blocked").notNull().default(0),
  phishingTested: integer("phishing_tested").notNull().default(0),
  correctnessPassed: integer("correctness_passed").notNull().default(0),
  correctnessTested: integer("correctness_tested").notNull().default(0),
  protocolPoints: real("protocol_points"),
  customBlocked: integer("custom_blocked"),
  customTested: integer("custom_tested"),
  score: real("score"),
  securityScore: real("security_score"),
  privacyScore: real("privacy_score"),
  performanceScore: real("performance_score"),
  band: text("band"),
  scope: text("scope").notNull().default(""),
  scoreStatus: text("score_status").notNull().default("complete"),
  // JSON array of machine-readable scoring flags from computeScore
  // (small-sample, nrd/adult/phishing/correctness-undertested,
  // dnssec/latency/protocol/reliability-unmeasured, overblock-undertested,
  // unfiltered-blocking-observed, baseline-partial; pre-v5 rows may carry
  // family-scope-privacy-track). Null on rows stored before this column
  // existed — unknown, not "no flags".
  scoreFlags: text("score_flags"),
  tier1Blocked: integer("tier1_blocked").notNull().default(0),
  tier1Tested: integer("tier1_tested").notNull().default(0),
  tier2Blocked: integer("tier2_blocked").notNull().default(0),
  tier2Tested: integer("tier2_tested").notNull().default(0),
  tier1Errors: integer("tier1_errors").notNull().default(0),
  tier2Errors: integer("tier2_errors").notNull().default(0),
  churnNote: text("churn_note"),
  dnssecPass: integer("dnssec_pass"),
  dnssecLevel: text("dnssec_level"),
  scoringVersion: integer("scoring_version").notNull().default(2),
  // Speedup pass (Neon-reviewed): which runner configuration produced
  // this run ("legacy" = pre-speedup single worker / concurrency 5, or
  // "fast") and how many query retries were caused by resolver
  // rate-limiting (harness pacing faults — never counted as errors).
  runnerConfigVersion: text("runner_config_version").notNull().default("legacy"),
  throttleRetries: integer("throttle_retries").notNull().default(0),
  cnameBlocked: integer("cname_blocked"),
  cnameTested: integer("cname_tested"),
  errorRate: real("error_rate"),
  errorCount: integer("error_count").notNull().default(0),
  totalQueries: integer("total_queries").notNull().default(0),
  sampleSetId: text("sample_set_id").notNull().default(""),
  latencyUncachedMedianMs: real("latency_uncached_median_ms"),
  latencyUncachedP95Ms: real("latency_uncached_p95_ms"),
  // DNS Robot-style latency split (v6): one cold-connection setup time,
  // a p90 for the cached-lookup distribution, the resolver's NSID
  // self-identification (answering PoP) when it offers one, and the
  // count of latency probes that went unanswered (failures are never
  // interpolated into the medians). All nullable — pre-v6 runs keep
  // nulls and render exactly as before.
  latencyConnectMs: real("latency_connect_ms"),
  latencyP90Ms: real("latency_p90_ms"),
  // Warm-repeat median (v8, DNS.ULTIMATE benchmark panel idea): the 8
  // cached names queried a second time immediately after the cached
  // round — the resolver's pure cache-hit path. Nullable; pre-v8 runs
  // keep null and render as before.
  latencyWarmMedianMs: real("latency_warm_median_ms"),
  latencyPop: text("latency_pop"),
  latencyProbeFailures: integer("latency_probe_failures"),
  latencyUnreliable: integer("latency_unreliable"),
  latencyNote: text("latency_note"),
  sampleDate: text("sample_date").notNull().default(""),
  detailJson: text("detail_json"),
  status: text("status").notNull().default("complete"),
  error: text("error"),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

export const samples = sqliteTable("samples", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  category: text("category").notNull().unique(),
  domainsJson: text("domains_json").notNull(),
  rawCount: integer("raw_count").notNull().default(0),
  sourceDate: text("source_date").notNull().default(""),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

// Immutable versioned sample sets (audit fix #3): every refresh inserts a
// new set_id here and flips sample_state.current_set_id; rows are never
// updated in place, so a run pinned to a set_id always sees the same data.
export const sampleSnapshots = sqliteTable(
  "sample_snapshots",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    setId: text("set_id").notNull(),
    category: text("category").notNull(),
    domainsJson: text("domains_json").notNull(),
    rawCount: integer("raw_count").notNull().default(0),
    sourceDate: text("source_date").notNull().default(""),
    fetchedAt: integer("fetched_at", { mode: "timestamp_ms" })
      .notNull()
      .$defaultFn(() => new Date()),
  },
  (table) => [uniqueIndex("sample_snapshots_set_category").on(table.setId, table.category)],
);

export const sampleState = sqliteTable("sample_state", {
  id: integer("id").primaryKey(),
  currentSetId: text("current_set_id").notNull().default(""),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

export const testJobs = sqliteTable("test_jobs", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  providerKey: text("provider_key").notNull(),
  label: text("label").notNull(),
  dohUrl: text("doh_url").notNull(),
  isCustom: integer("is_custom").notNull().default(0),
  kind: text("kind").notNull().default("single"),
  status: text("status").notNull().default("queued"),
  phase: text("phase").notNull().default(""),
  queriesDone: integer("queries_done").notNull().default(0),
  queriesTotal: integer("queries_total").notNull().default(0),
  runId: integer("run_id"),
  error: text("error"),
  // Runner configuration pinned at ENQUEUE time (same pattern as
  // sample_set_id): jobs enqueued before the speedup deploy are
  // "legacy" and execute under the legacy parameters (single worker,
  // concurrency 5, old timeouts) even on the new code — one pass runs
  // under one config, end to end. New enqueues are stamped "fast".
  runnerConfigVersion: text("runner_config_version").notNull().default("legacy"),
  // Query-level rate-limit retries during this job's run (a query that
  // succeeds on retry is not an error and never touches error_rate).
  throttleRetries: integer("throttle_retries").notNull().default(0),
  // JSON PacerCaps override (+ requeue count) for THROTTLED_ABORT
  // re-queues, which run at reduced speed (3 concurrent / 8 QPS).
  pacerOverride: text("pacer_override"),
  sampleSetId: text("sample_set_id").notNull().default(""),
  customHash: text("custom_hash").notNull().default(""),
  customDomainsJson: text("custom_domains_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
  startedAt: integer("started_at", { mode: "timestamp_ms" }),
  finishedAt: integer("finished_at", { mode: "timestamp_ms" }),
  heartbeatAt: integer("heartbeat_at", { mode: "timestamp_ms" }),
});

export const customProviders = sqliteTable("custom_providers", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  label: text("label").notNull(),
  dohUrl: text("doh_url").notNull().unique(),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});
