import { and, asc, desc, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import {
  customDnsTestResultSchema,
  customProviderSchema,
  diffCategorySchema,
  domainLookupResultSchema,
  jobSchema,
  privacyCheckResultSchema,
  protocolProbeResultSchema,
  providerSchema,
  runDetailSchema,
  runSchema,
  sampleDomainCategorySchema,
  sampleInfoSchema,
  type DomainLookupResult,
  type Job,
  type Run,
  type RunDetail,
} from "../../shared/types";
import type { AppDb } from "./db";
import * as schema from "./schema";
import { BASELINE, BASELINE_DATE, CATALOG, CONTROL_KEYS, scopeForKey } from "./data/catalog";
import { dohQuery, hasRealA } from "./dns/doh";
import { probeProviderProtocols, sanitizeDnsError } from "./dns/dot";
import { checkResolverPrivacy } from "./dns/privacy";
import { fastRunnerFor, pooled } from "./engine/pacer";
import { runCustomDnsQuickTest } from "./runner/customDns";
import {
  ensureWorkersRunning,
  getActiveWorkers,
  interleaveByHostGroup,
  MAX_PENDING_JOBS,
  reapStaleJobs,
  resolveQueueTarget,
  type JobRow,
} from "./queue/scheduler";
import { emitEvent } from "./queue/events";
import { executeRun, getActiveRunExecutions, normalizeDetail, type RunRow } from "./runner/execute";
import {
  EXPECTED_CATEGORIES,
  getCachedSamples,
  getSamples,
  lastSampleRefreshAt,
  sampleSetId,
  type SampleSet,
} from "./samples/store";
import { checkRefusedCanary, classify, computeScore, SCORING_VERSION, trackForScope } from "./scoring/score";
import { ClientError, csvCell, hashString, normalizeDomain, normalizeDomainList, resolveSafeDohUrl } from "./security/ssrf";

function parseScoreFlags(raw: string | null): string[] | null {
  if (!raw) return null;
  try { const v = JSON.parse(raw); return Array.isArray(v) ? v.filter((x) => typeof x === "string") : null; } catch { return null; }
}

function runToApi(r: RunRow): Run {
  return {
    id: r.id,
    provider_key: r.providerKey,
    label: r.label,
    group_name: r.groupName,
    doh_url: r.dohUrl,
    is_custom: r.isCustom === 1,
    is_baseline: r.isBaseline === 1,
    latency_median_ms: r.latencyMedianMs,
    latency_min_ms: r.latencyMinMs,
    latency_p95_ms: r.latencyP95Ms,
    latency_uncached_median_ms: r.latencyUncachedMedianMs,
    latency_unreliable: r.latencyUnreliable,
    latency_note: r.latencyNote,
    latency_uncached_p95_ms: r.latencyUncachedP95Ms,
    latency_connect_ms: r.latencyConnectMs,
    latency_p90_ms: r.latencyP90Ms,
    latency_warm_median_ms: r.latencyWarmMedianMs,
    latency_pop: r.latencyPop,
    latency_probe_failures: r.latencyProbeFailures,
    ads_blocked: r.adsBlocked,
    ads_tested: r.adsTested,
    trackers_blocked: r.trackersBlocked,
    trackers_tested: r.trackersTested,
    malware_blocked: r.malwareBlocked,
    malware_tested: r.malwareTested,
    nrd_blocked: r.nrdBlocked,
    nrd_tested: r.nrdTested,
    tier1_blocked: r.tier1Blocked,
    tier1_tested: r.tier1Tested,
    tier2_blocked: r.tier2Blocked,
    tier2_tested: r.tier2Tested,
    tier1_errors: r.tier1Errors,
    tier2_errors: r.tier2Errors,
    churn_note: r.churnNote,
    dnssec_pass: r.dnssecPass === null ? null : r.dnssecPass === 1,
    dnssec_level: r.dnssecLevel,
    scoring_version: r.scoringVersion,
    runner_config_version: r.runnerConfigVersion,
    throttle_retries: r.throttleRetries,
    cname_blocked: r.cnameBlocked,
    cname_tested: r.cnameTested,
    error_rate: r.errorRate,
    score: r.score,
    security_score: r.securityScore,
    privacy_score: r.privacyScore,
    performance_score: r.performanceScore,
    band: r.band,
    score_flags: parseScoreFlags(r.scoreFlags),
    scope: r.scope || scopeForKey(r.providerKey.startsWith("custom:") ? undefined : r.providerKey, r.isCustom === 1),
    // Baseline imports are partial historical counts, labeled distinctly as
    // partial (also relabels rows stored as legacy/incomplete/complete by
    // older imports, without rewriting stored rows).
    score_status:
      r.isBaseline === 1 && ["incomplete", "complete", "legacy"].includes(r.scoreStatus)
        ? "partial"
        : r.scoreStatus,
    degraded: r.errorRate !== null && r.errorRate > 0.02 && r.errorRate <= 0.15,
    custom_blocked: r.customBlocked,
    custom_tested: r.customTested,
    sample_date: r.sampleDate,
    sample_set_id: r.sampleSetId,
    status: r.status,
    error: r.error,
    created_at: r.createdAt.toISOString(),
  };
}

function jobToApi(j: JobRow): Job {
  return {
    id: j.id,
    provider_key: j.providerKey,
    label: j.label,
    status: j.status,
    kind: j.kind,
    phase: j.phase,
    queries_done: j.queriesDone,
    queries_total: j.queriesTotal,
    run_id: j.runId,
    error: j.error,
    runner_config_version: j.runnerConfigVersion,
    throttle_retries: j.throttleRetries,
    sample_set_id: j.sampleSetId,
    created_at: j.createdAt.toISOString(),
    started_at: j.startedAt ? j.startedAt.toISOString() : null,
    finished_at: j.finishedAt ? j.finishedAt.toISOString() : null,
  };
}

function formatSampleInfo(sets: SampleSet[]) {
  const byCat = new Map(sets.map((s) => [s.category, s]));
  return EXPECTED_CATEGORIES.map((cat) => {
    const s = byCat.get(cat);
    return {
      category: cat,
      valid_domains: s?.domains.length ?? 0,
      raw_count: s?.rawCount ?? 0,
      source_date: s?.sourceDate ?? "",
      fetched_at: s ? s.fetchedAt.toISOString() : "",
    };
  });
}

function safeParseDetail(raw: string | null): RunDetail | null {
  if (!raw) return null;
  try {
    return normalizeDetail(JSON.parse(raw));
  } catch {
    return null;
  }
}

export interface ActionDef<Req extends z.ZodTypeAny, Res extends z.ZodTypeAny> {
  request: Req;
  response: Res;
  handler: (db: AppDb, args: z.infer<Req>) => Promise<z.infer<Res>>;
}

function defineAction<Req extends z.ZodTypeAny, Res extends z.ZodTypeAny>(def: ActionDef<Req, Res>): ActionDef<Req, Res> {
  return def;
}

export const Actions = {
  getCatalog: defineAction({
    request: z.object({}).default({}),
    response: z.object({ providers: z.array(providerSchema) }),
    async handler() {
      return {
        providers: CATALOG.map((p) => ({
          key: p.key,
          label: p.label,
          group: p.group,
          dohUrl: p.dohUrl,
          ips: p.ips,
          dot: p.dot,
          note: p.note,
          tier: p.tier ?? null,
          scope: p.scope,
          host_group: p.hostGroup,
        })),
      };
    },
  }),

  getSampleInfo: defineAction({
    request: z.object({}).default({}),
    response: z.object({
      samples: z.array(sampleInfoSchema),
      sample_set_id: z.string(),
      note: z.string().nullable(),
    }),
    async handler(db) {
      // Fast non-blocking read when cached; never stall initial page load for 60s
      const cached = await getCachedSamples(db);
      if (cached.length > 0) {
        return { samples: formatSampleInfo(cached), sample_set_id: sampleSetId(cached), note: null };
      }
      return {
        samples: formatSampleInfo([]),
        sample_set_id: "",
        note: "No sample snapshot built yet — click Refresh samples or start a test to build one from live feeds.",
      };
    },
  }),

  getSampleDomains: defineAction({
    request: z.object({}).default({}),
    response: z.object({
      sample_set_id: z.string(),
      categories: z.array(sampleDomainCategorySchema),
    }),
    async handler(db) {
      const sets = await getCachedSamples(db);
      const byCat = new Map(sets.map((s) => [s.category, s]));
      const categories = EXPECTED_CATEGORIES.map((cat) => {
        const s = byCat.get(cat);
        return {
          category: cat,
          domains: (s?.domains ?? []).map((d) => ({
            domain: d,
            source: s?.sources[d] ?? null,
          })),
        };
      });
      return { sample_set_id: sampleSetId(sets), categories };
    },
  }),

  refreshSamples: defineAction({
    request: z.object({ force: z.boolean().optional() }).default({}),
    response: z.object({
      samples: z.array(sampleInfoSchema),
      sample_set_id: z.string(),
      note: z.string().nullable(),
    }),
    async handler(db, args) {
      const last = await lastSampleRefreshAt(db);
      if (!args.force && last > 0 && Date.now() - last < 3600 * 1000) {
        const sets = await getCachedSamples(db);
        const mins = Math.max(1, Math.ceil((3600 * 1000 - (Date.now() - last)) / 60000));
        return {
          samples: formatSampleInfo(sets),
          sample_set_id: sampleSetId(sets),
          note: `Samples were refreshed less than an hour ago — showing the current set. Next refresh available in ~${mins} min.`,
        };
      }
      const sets = await getSamples(db, true);
      return { samples: formatSampleInfo(sets), sample_set_id: sampleSetId(sets), note: null };
    },
  }),

  validateProvider: defineAction({
    request: z.object({ dohUrl: z.string().trim().min(8).max(500) }),
    response: z.object({ ok: z.boolean(), message: z.string() }),
    async handler(_db, args) {
      let pinnedIps: string[];
      try {
        pinnedIps = (await resolveSafeDohUrl(args.dohUrl)).pinnedIps;
      } catch (e) {
        return { ok: false, message: sanitizeDnsError(e) };
      }
      try {
        const ans = await dohQuery(args.dohUrl, "example.com", "A", undefined, { pinnedIps });
        if (hasRealA(ans)) {
          return { ok: true, message: `Endpoint answers — example.com resolved to ${ans.ips.join(", ")}.` };
        }
        return { ok: false, message: "Endpoint responded but returned no real A record for example.com." };
      } catch (e) {
        return {
          ok: false,
          message: `Endpoint did not answer a DNS query: ${sanitizeDnsError(e)}`,
        };
      }
    },
  }),

  runTest: defineAction({
    request: z.object({
      providerKey: z.string().max(80).optional(),
      dohUrl: z.string().trim().max(500).optional(),
      label: z.string().trim().max(80).optional(),
      customDomains: z.array(z.string().trim().min(3).max(253)).max(50).optional(),
    }),
    response: z.object({ run: runSchema }),
    async handler(db, args) {
      const active = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]))
        .limit(1);
      if (active.length > 0 || getActiveWorkers() > 0 || getActiveRunExecutions() > 0) {
        throw new ClientError(
          "A test is already in progress — direct runs cannot overlap the queue. Use enqueueTests instead.",
        );
      }
      const target = await resolveQueueTarget(args);
      const customDomains = args.customDomains ? normalizeDomainList(args.customDomains) : undefined;
      const sets = await getSamples(db, false);
      const row = await executeRun(db, target, sets, customDomains, undefined, fastRunnerFor(target.hostGroup));
      return { run: runToApi(row) };
    },
  }),

  baselineAll: defineAction({
    request: z.object({}).default({}),
    response: z.object({
      enqueued: z.number(),
      skipped_duplicates: z.number(),
      sample_set_id: z.string(),
    }),
    async handler(db) {
      const sets = await getSamples(db, false);
      const setId = sampleSetId(sets);
      const ordered = interleaveByHostGroup(CATALOG);
      const { enqueued, skipped } = db.transaction((tx) => {
        const pending = tx
          .select({ id: schema.testJobs.id })
          .from(schema.testJobs)
          .where(inArray(schema.testJobs.status, ["queued", "running"]))
          .all();
        if (pending.length >= MAX_PENDING_JOBS) {
          throw new ClientError(`The test queue is full (${pending.length} jobs pending, cap ${MAX_PENDING_JOBS}).`);
        }
        let added = 0;
        let dupes = 0;
        for (const def of ordered) {
          if (pending.length + added >= MAX_PENDING_JOBS) break;
          const existing = tx
            .select({ id: schema.testJobs.id })
            .from(schema.testJobs)
            .where(
              and(
                eq(schema.testJobs.providerKey, def.key),
                eq(schema.testJobs.sampleSetId, setId),
                eq(schema.testJobs.customHash, ""),
                eq(schema.testJobs.runnerConfigVersion, "fast"),
                inArray(schema.testJobs.status, ["queued", "running"]),
              ),
            )
            .limit(1)
            .all();
          if (existing.length > 0) {
            dupes++;
            continue;
          }
          tx.insert(schema.testJobs)
            .values({
              providerKey: def.key,
              label: def.label,
              dohUrl: def.dohUrl,
              isCustom: 0,
              kind: "baseline",
              status: "queued",
              sampleSetId: setId,
              customHash: "",
              runnerConfigVersion: "fast",
            })
            .run();
          added++;
        }
        return { enqueued: added, skipped: dupes };
      });
      if (enqueued > 0) emitEvent("queue");
      ensureWorkersRunning(db);
      return { enqueued, skipped_duplicates: skipped, sample_set_id: setId };
    },
  }),

  enqueueTests: defineAction({
    request: z.object({
      items: z
        .array(
          z.object({
            providerKey: z.string().max(80).optional(),
            dohUrl: z.string().trim().max(500).optional(),
            label: z.string().trim().max(80).optional(),
          }),
        )
        .min(1)
        .max(40),
      kind: z.enum(["single", "baseline"]).default("single"),
      customDomains: z.array(z.string().trim().min(3).max(253)).max(50).optional(),
    }),
    response: z.object({
      job_ids: z.array(z.number()),
      enqueued: z.array(z.string()),
      skipped_duplicates: z.array(z.string()),
    }),
    async handler(db, args) {
      const customDomains = args.customDomains ? normalizeDomainList(args.customDomains) : undefined;
      const customHash =
        customDomains && customDomains.length > 0 ? hashString([...customDomains].sort().join(",")) : "";

      const cached = await getCachedSamples(db);
      const setId = sampleSetId(cached);

      const resolved = [];
      for (const item of args.items) {
        resolved.push({ item, target: await resolveQueueTarget(item) });
      }
      const ordered =
        args.kind === "baseline" ? interleaveByHostGroup(resolved, (r) => r.target.hostGroup) : resolved;

      const { ids, enqueued, skipped } = db.transaction((tx) => {
        const pending = tx
          .select({ id: schema.testJobs.id })
          .from(schema.testJobs)
          .where(inArray(schema.testJobs.status, ["queued", "running"]))
          .all();
        if (pending.length + args.items.length > MAX_PENDING_JOBS) {
          throw new ClientError(
            `Enqueueing ${args.items.length} jobs would exceed the queue cap (${pending.length}/${MAX_PENDING_JOBS} pending).`,
          );
        }

        const outIds: number[] = [];
        const outEnqueued: string[] = [];
        const outSkipped: string[] = [];

        for (const { target } of ordered) {
          const providerKey = target.def?.key ?? `custom:${target.dohUrl}`;
          const existing = tx
            .select({ id: schema.testJobs.id })
            .from(schema.testJobs)
            .where(
              and(
                eq(schema.testJobs.providerKey, providerKey),
                eq(schema.testJobs.sampleSetId, setId),
                eq(schema.testJobs.customHash, customHash),
                eq(schema.testJobs.runnerConfigVersion, "fast"),
                inArray(schema.testJobs.status, ["queued", "running"]),
              ),
            )
            .limit(1)
            .all();
          const ex = existing[0];
          if (ex) {
            outIds.push(ex.id);
            outSkipped.push(providerKey);
            continue;
          }
          const inserted = tx
            .insert(schema.testJobs)
            .values({
              providerKey,
              label: target.label,
              dohUrl: target.dohUrl,
              isCustom: target.isCustom,
              kind: args.kind,
              status: "queued",
              sampleSetId: setId,
              customHash,
              customDomainsJson: customDomains && customDomains.length > 0 ? JSON.stringify(customDomains) : null,
              runnerConfigVersion: "fast",
            })
            .returning({ id: schema.testJobs.id })
            .all();
          const row = inserted[0];
          if (row) {
            outIds.push(row.id);
            outEnqueued.push(providerKey);
          }
        }
        return { ids: outIds, enqueued: outEnqueued, skipped: outSkipped };
      });

      ensureWorkersRunning(db);
      emitEvent("queue");
      return { job_ids: ids, enqueued, skipped_duplicates: skipped };
    },
  }),

  processQueue: defineAction({
    request: z.object({}).default({}),
    response: z.object({ processed: z.number(), busy: z.boolean() }),
    async handler(db) {
      const { started, activeWorkers } = ensureWorkersRunning(db);
      return { processed: started, busy: activeWorkers > 0 };
    },
  }),

  getQueueStatus: defineAction({
    request: z.object({}).default({}),
    response: z.object({ jobs: z.array(jobSchema), queued: z.number(), running: z.number() }),
    async handler(db) {
      await reapStaleJobs(db);
      const active = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]))
        .orderBy(asc(schema.testJobs.id));
      const recent = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["complete", "failed", "cancelled"]))
        .orderBy(desc(schema.testJobs.id))
        .limit(10);
      if (active.some((j) => j.status === "queued")) {
        ensureWorkersRunning(db);
      }
      return {
        jobs: [...active, ...recent].map(jobToApi),
        queued: active.filter((j) => j.status === "queued").length,
        running: active.filter((j) => j.status === "running").length,
      };
    },
  }),

  cancelJob: defineAction({
    request: z.object({ jobId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), message: z.string() }),
    async handler(db, args) {
      const updated = await db
        .update(schema.testJobs)
        .set({ status: "cancelled", phase: "Cancelled", finishedAt: new Date() })
        .where(and(eq(schema.testJobs.id, args.jobId), eq(schema.testJobs.status, "queued")))
        .returning({ id: schema.testJobs.id });
      if (updated.length > 0) {
        emitEvent("queue");
        return { ok: true, message: "Removed from the queue." };
      }
      const rows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.id, args.jobId)).limit(1);
      const job = rows[0];
      if (!job) return { ok: false, message: "Job not found." };
      return {
        ok: false,
        message:
          job.status === "running"
            ? "That job already started running — running jobs finish or fail on their own."
            : "That job is no longer queued.",
      };
    },
  }),

  listRuns: defineAction({
    request: z.object({ limit: z.number().int().positive().max(2000).default(200) }).default({ limit: 200 }),
    response: z.object({ runs: z.array(runSchema) }),
    async handler(db, args) {
      const rows = await db
        .select()
        .from(schema.testRuns)
        .orderBy(desc(schema.testRuns.createdAt), desc(schema.testRuns.id))
        .limit(args.limit);
      return { runs: rows.map(runToApi) };
    },
  }),

  getRunDetail: defineAction({
    request: z.object({ runId: z.number().int().positive() }),
    response: z.object({ detail: runDetailSchema.nullable() }),
    async handler(db, args) {
      const rows = await db.select().from(schema.testRuns).where(eq(schema.testRuns.id, args.runId)).limit(1);
      const row = rows[0];
      if (!row) return { detail: null };
      return { detail: safeParseDetail(row.detailJson) };
    },
  }),

  diffRuns: defineAction({
    request: z.object({ runA: z.number().int().positive(), runB: z.number().int().positive() }),
    response: z.object({
      sample_mismatch: z.boolean(),
      sample_a: z.string(),
      sample_b: z.string(),
      categories: z.array(diffCategorySchema),
    }),
    async handler(db, args) {
      const load = async (id: number) => {
        const rows = await db.select().from(schema.testRuns).where(eq(schema.testRuns.id, id)).limit(1);
        const row = rows[0];
        if (!row) throw new ClientError(`Run ${id} not found`);
        return { row, detail: safeParseDetail(row.detailJson) };
      };
      const a = await load(args.runA);
      const b = await load(args.runB);
      const cats: Array<keyof RunDetail> = [
        "ads",
        "trackers",
        "malware",
        "nrd",
        "overblock1",
        "overblock2",
        "cname",
        "custom",
      ];
      const categories = cats.map((cat) => {
        const aMap = new Map((a.detail?.[cat] ?? []).map((e) => [e.domain, e.status]));
        const bMap = new Map((b.detail?.[cat] ?? []).map((e) => [e.domain, e.status]));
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
        sample_mismatch: a.row.sampleSetId !== b.row.sampleSetId,
        sample_a: a.row.sampleSetId,
        sample_b: b.row.sampleSetId,
        categories,
      };
    },
  }),

  exportRuns: defineAction({
    request: z.object({}).default({}),
    response: z.object({ json: z.string(), csv: z.string(), count: z.number() }),
    async handler(db) {
      const rows = await db
        .select()
        .from(schema.testRuns)
        .orderBy(desc(schema.testRuns.createdAt), desc(schema.testRuns.id))
        .limit(300);
      const api = rows.map(runToApi);
      const header =
        "id,label,provider_key,score,band,scope,score_status,scoring_version,runner_config_version,throttle_retries,security,privacy,performance,latency_median_ms,latency_p95_ms,latency_connect_ms,latency_p90_ms,latency_warm_median_ms,latency_uncached_median_ms,latency_pop,latency_probe_failures,ads,trackers,malware,nrd,tier1_blocked,tier2_blocked,dnssec_pass,dnssec_level,error_rate,score_flags,sample_set_id,created_at";
      const lines = api.map((r) =>
        [
          r.id,
          r.label,
          r.provider_key,
          r.score ?? "",
          r.band ?? "",
          r.scope,
          r.score_status,
          r.scoring_version,
          r.runner_config_version,
          r.throttle_retries,
          r.security_score ?? "",
          r.privacy_score ?? "",
          r.performance_score ?? "",
          r.latency_median_ms ?? "",
          r.latency_p95_ms ?? "",
          r.latency_connect_ms ?? "",
          r.latency_p90_ms ?? "",
          r.latency_warm_median_ms ?? "",
          r.latency_uncached_median_ms ?? "",
          r.latency_pop ?? "",
          r.latency_probe_failures ?? "",
          `${r.ads_blocked}/${r.ads_tested}`,
          `${r.trackers_blocked}/${r.trackers_tested}`,
          `${r.malware_blocked}/${r.malware_tested}`,
          `${r.nrd_blocked}/${r.nrd_tested}`,
          r.tier1_blocked,
          r.tier2_blocked,
          r.dnssec_pass ?? "",
          r.dnssec_level ?? "",
          r.error_rate ?? "",
          (r.score_flags ?? []).join(";"),
          r.sample_set_id,
          r.created_at,
        ]
          .map(csvCell)
          .join(","),
      );
      return { json: JSON.stringify(api, null, 2), csv: [header, ...lines].join("\n"), count: api.length };
    },
  }),

  deleteRun: defineAction({
    request: z.object({ runId: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(db, args) {
      await db.delete(schema.testRuns).where(eq(schema.testRuns.id, args.runId));
      emitEvent("runs");
      return { ok: true as const };
    },
  }),

  listCustomProviders: defineAction({
    request: z.object({}).default({}),
    response: z.object({ providers: z.array(customProviderSchema) }),
    async handler(db) {
      const rows = await db.select().from(schema.customProviders).orderBy(asc(schema.customProviders.label));
      return { providers: rows.map((r) => ({ id: r.id, label: r.label, doh_url: r.dohUrl })) };
    },
  }),

  saveCustomProvider: defineAction({
    request: z.object({
      label: z.string().trim().min(1).max(80),
      dohUrl: z.string().trim().min(8).max(500),
    }),
    response: z.object({ id: z.number() }),
    async handler(db, args) {
      await resolveSafeDohUrl(args.dohUrl);
      const inserted = await db
        .insert(schema.customProviders)
        .values({ label: args.label, dohUrl: args.dohUrl })
        .onConflictDoNothing({ target: schema.customProviders.dohUrl })
        .returning({ id: schema.customProviders.id });
      let id = inserted[0]?.id;
      if (id === undefined) {
        const existing = await db
          .select()
          .from(schema.customProviders)
          .where(eq(schema.customProviders.dohUrl, args.dohUrl))
          .limit(1);
        id = existing[0]?.id;
      }
      if (id === undefined) throw new Error("saveCustomProvider: no row");
      return { id };
    },
  }),

  deleteCustomProvider: defineAction({
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(db, args) {
      await db.delete(schema.customProviders).where(eq(schema.customProviders.id, args.id));
      return { ok: true as const };
    },
  }),

  importBaseline: defineAction({
    request: z.object({}).default({}),
    response: z.object({ imported: z.number() }),
    async handler(db) {
      const existing = await db
        .select()
        .from(schema.testRuns)
        .where(eq(schema.testRuns.isBaseline, 1))
        .limit(1);
      if (existing.length > 0) return { imported: 0 };
      const when = new Date("2026-12-03T20:00:00-05:00");
      let imported = 0;
      for (const b of BASELINE) {
        const def = CATALOG.find((p) => p.key === b.key);
        if (!def) continue;
        const scored = computeScore({
          isControl: CONTROL_KEYS.has(def.key),
          track: trackForScope(def.scope),
          scope: def.scope,
          malwareBlocked: b.malware[0],
          malwareTested: b.malware[1],
          adsBlocked: b.ads[0],
          adsTested: b.ads[1],
          trackersBlocked: b.trackers[0],
          trackersTested: b.trackers[1],
          nrdBlocked: b.nrd[0],
          nrdTested: b.nrd[1],
          tier1Blocked: 0,
          tier2Blocked: 0,
          overblockTested: 0,
          dnssecPoints: null,
          errorRate: 0,
        });
        await db.insert(schema.testRuns).values({
          providerKey: def.key,
          label: def.label,
          groupName: def.group,
          dohUrl: def.dohUrl,
          isCustom: 0,
          isBaseline: 1,
          latencyMedianMs: null,
          latencyMinMs: null,
          latencyP95Ms: null,
          adsBlocked: b.ads[0],
          adsTested: b.ads[1],
          trackersBlocked: b.trackers[0],
          trackersTested: b.trackers[1],
          malwareBlocked: b.malware[0],
          malwareTested: b.malware[1],
          nrdBlocked: b.nrd[0],
          nrdTested: b.nrd[1],
          score: scored.score,
          securityScore: scored.security,
          privacyScore: scored.privacy,
          performanceScore: scored.performance,
          band: scored.band,
          scope: def.scope,
          // Partial by construction: Dec 3 counts are far below the core
          // sample gates and have no DNSSEC/overblock suite, so there is no
          // composite score — label it partial (distinctly, with the flag
          // below), never complete/legacy-as-if-scored.
          scoreStatus: "partial",
          scoreFlags: JSON.stringify([...scored.flags, "baseline-partial"]),
          churnNote:
            "Baseline import (Dec 3, 2026): partial historical counts only — below core sample gates, no DNSSEC/overblock suite, no composite score. Not comparable to a full run.",
          // Baseline counts are historical, but subscores are computed with
          // the current formula at import time — label it with that version;
          // the UI still shows baseline imports as their own era.
          scoringVersion: SCORING_VERSION,
          sampleDate: BASELINE_DATE,
          sampleSetId: "baseline-2026-12-03",
          detailJson: null,
          status: "complete",
          error: null,
          createdAt: when,
        });
        imported++;
      }
      if (imported > 0) emitEvent("runs");
      return { imported };
    },
  }),

  lookupDomain: defineAction({
    request: z.object({
      domain: z.string().trim().min(3).max(253),
      qtype: z.enum(["A", "AAAA", "CNAME"]).default("A"),
    }),
    response: z.object({
      domain: z.string(),
      qtype: z.string(),
      results: z.array(domainLookupResultSchema),
    }),
    async handler(db, args) {
      const domain = normalizeDomain(args.domain);
      if (!domain) throw new ClientError(`Invalid domain: ${args.domain}`);
      const customs = await db.select().from(schema.customProviders).orderBy(asc(schema.customProviders.label));
      // Stored custom providers are re-validated at use time and pinned to
      // the validated IPs; one that now resolves private becomes an error
      // row instead of a fetch to an internal address.
      const customTargets = await Promise.all(
        customs.map(async (c) => {
          const base = { key: `custom:${c.dohUrl}`, label: c.label, group: "custom", dohUrl: c.dohUrl };
          try {
            return { ...base, pinnedIps: (await resolveSafeDohUrl(c.dohUrl)).pinnedIps, invalid: null as string | null };
          } catch (e) {
            return { ...base, pinnedIps: undefined as string[] | undefined, invalid: sanitizeDnsError(e) };
          }
        }),
      );
      const targets = [
        ...CATALOG.map((p) => ({
          key: p.key, label: p.label, group: p.group, dohUrl: p.dohUrl,
          pinnedIps: undefined as string[] | undefined, invalid: null as string | null,
        })),
        ...customTargets,
      ];
      const results = await pooled(targets, 10, async (t): Promise<DomainLookupResult> => {
        const t0 = performance.now();
        try {
          if (t.invalid) throw new ClientError(t.invalid);
          const ans = await dohQuery(t.dohUrl, domain, args.qtype, 4500, { pinnedIps: t.pinnedIps });
          const latencyMs = Math.round((performance.now() - t0) * 10) / 10;
          let canaryOk = true;
          if (ans.rcode === 5) {
            const c = await checkRefusedCanary(t.dohUrl, (name) =>
              dohQuery(t.dohUrl, name, "A", undefined, { pinnedIps: t.pinnedIps }),
            );
            canaryOk = c.alive;
          }
          const hasBlockEde = ans.ede.includes(15) || ans.ede.includes(16) || ans.ede.includes(17);
          const status =
            ans.truncated || ans.ede.includes(18)
              ? "error"
              : hasBlockEde
                ? "blocked"
                : (args.qtype === "AAAA" || args.qtype === "CNAME") &&
                    ans.rcode === 0 &&
                    ans.ips.length === 0 &&
                    ans.cnames.length === 0
                  ? "allowed"
                  : args.qtype === "CNAME" && ans.rcode === 0 && ans.cnames.length > 0 && ans.ips.length === 0
                    ? "allowed"
                    : classify(ans, canaryOk);
          return {
            provider_key: t.key,
            label: t.label,
            group: t.group,
            doh_url: t.dohUrl,
            status,
            rcode: ans.rcode,
            ede: ans.ede,
            ips: ans.ips,
            cnames: ans.cnames,
            latency_ms: latencyMs,
            error: null,
          };
        } catch (e) {
          return {
            provider_key: t.key,
            label: t.label,
            group: t.group,
            doh_url: t.dohUrl,
            status: "error",
            rcode: null,
            ede: [],
            ips: [],
            cnames: [],
            latency_ms: null,
            error: sanitizeDnsError(e),
          };
        }
      });
      return { domain, qtype: args.qtype, results };
    },
  }),

  probeProtocols: defineAction({
    request: z.object({
      providerKey: z.string().min(1).max(80),
      domain: z.string().trim().min(3).max(253).default("example.com"),
    }),
    response: z.object({
      provider_key: z.string(),
      label: z.string(),
      domain: z.string(),
      probes: z.array(protocolProbeResultSchema),
    }),
    async handler(_db, args) {
      const def = CATALOG.find((p) => p.key === args.providerKey);
      if (!def) throw new ClientError(`Unknown provider: ${args.providerKey}`);
      const domain = normalizeDomain(args.domain) ?? "example.com";
      const probes = await probeProviderProtocols(def, domain);
      return { provider_key: def.key, label: def.label, domain, probes };
    },
  }),

  checkPrivacyProtocols: defineAction({
    request: z.object({
      providerKey: z.string().min(1).max(80),
    }),
    response: privacyCheckResultSchema,
    async handler(_db, args) {
      const def = CATALOG.find((p) => p.key === args.providerKey);
      if (!def) throw new ClientError(`Unknown provider: ${args.providerKey}`);
      return checkResolverPrivacy(def);
    },
  }),

  testCustomDns: defineAction({
    request: z.object({
      address: z.string().trim().min(3).max(500),
      label: z.string().trim().max(80).optional(),
    }),
    response: customDnsTestResultSchema,
    async handler(_db, args) {
      return runCustomDnsQuickTest(args.address);
    },
  }),
};

export type ActionName = keyof typeof Actions;
export type ActionRequest<K extends ActionName> = z.input<(typeof Actions)[K]["request"]>;
export type ActionResponse<K extends ActionName> = z.output<(typeof Actions)[K]["response"]>;
