import { and, asc, desc, eq, getTableColumns, inArray } from "drizzle-orm";
import { z } from "zod";
import {
  customProviderSchema,
  diffCategorySchema,
  protocolProbeResultSchema,
  providerSchema,
  runDetailSchema,
  runSchema,
  sampleDomainCategorySchema,
  sampleInfoSchema,
  type Run,
  type RunDetail,
} from "../../shared/types";
import { readSnapshotSamples, type AppDb } from "./db";
import * as schema from "./schema";
import { BASELINE, BASELINE_DATE, CATALOG, scopeForKey } from "./data/catalog";
import { PROBE_DOMAIN } from "../../shared/dnsWire";
import { dohQuery, hasRealA } from "./dns/doh";
import { probeProviderProtocols, sanitizeDnsError } from "./dns/dot";
import {
  ensureWorkersRunning,
  interleaveByHostGroup,
  MAX_PENDING_JOBS,
} from "./queue/scheduler";
import { emitEvent } from "./queue/events";
import { normalizeDetail, type RunRow } from "./runner/execute";
import {
  EXPECTED_CATEGORIES,
  getCachedSamples,
  getSamples,
  lastSampleRefreshAt,
  sampleSetId,
  type SampleSet,
} from "./samples/store";
import { bandFor, computeScore, groupTrackFor, SCORING_VERSION } from "./scoring/score";
import { MAX_LIST_RUNS, pruneRunsToRetention } from "../../shared/retention";
import { ClientError, csvCell, normalizeDomain, resolveSafeDohUrl } from "./security/ssrf";

/**
 * Explicit column projection for listRuns / exportRuns: omits the large
 * `detailJson` blob (tens of KB per run) so listing/exporting never loads
 * unused per-domain JSON payloads into memory.
 */
const { detailJson: _omitDetailJson, ...RUN_SUMMARY_COLUMNS } = getTableColumns(schema.testRuns);
type RunSummaryRow = Omit<RunRow, "detailJson">;

function parseScoreFlags(raw: string | null): string[] | null {
  if (!raw) return null;
  try { const v = JSON.parse(raw); return Array.isArray(v) ? v.filter((x) => typeof x === "string") : null; } catch { return null; }
}

function runToApi(r: RunSummaryRow): Run {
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
    adult_blocked: r.adultBlocked,
    adult_tested: r.adultTested,
    phishing_blocked: r.phishingBlocked,
    phishing_tested: r.phishingTested,
    correctness_passed: r.correctnessPassed,
    correctness_tested: r.correctnessTested,
    protocol_points: r.protocolPoints,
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
    // Derived from score (shared SCORE_BANDS) so exported band can never
    // disagree with the grade/color the client derives from the same score.
    band: r.score === null ? r.band : bandFor(r.score),
    score_flags: parseScoreFlags(r.scoreFlags),
    scope: r.scope || scopeForKey(r.providerKey.startsWith("custom:") ? undefined : r.providerKey, r.isCustom === 1),
    // Baseline imports are partial historical counts, labeled distinctly as
    // partial (also relabels rows stored as legacy/incomplete/complete by
    // older imports, without rewriting stored rows).
    score_status:
      r.isBaseline === 1 && ["incomplete", "complete", "legacy"].includes(r.scoreStatus)
        ? "partial"
        : r.scoreStatus,
    degraded: r.errorRate !== null && r.errorRate > 0.02,
    custom_blocked: r.customBlocked,
    custom_tested: r.customTested,
    sample_date: r.sampleDate,
    sample_set_id: r.sampleSetId,
    status: r.status,
    error: r.error,
    created_at: r.createdAt.toISOString(),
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
          ips: p.primaryIp ? (p.secondaryIp ? `${p.primaryIp} · ${p.secondaryIp}` : p.primaryIp) : "—",
          primaryIp: p.primaryIp,
          secondaryIp: p.secondaryIp,
          primaryIpv6: p.primaryIpv6,
          secondaryIpv6: p.secondaryIpv6,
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
      const snap = readSnapshotSamples()?.getSampleInfo;
      const parsed = snap ? z.object({
        samples: z.array(sampleInfoSchema),
        sample_set_id: z.string(),
        note: z.string().nullable().optional(),
      }).safeParse(snap) : null;
      if (parsed?.success && parsed.data.samples.some((s) => s.valid_domains > 0)) {
        return {
          samples: parsed.data.samples,
          sample_set_id: parsed.data.sample_set_id,
          note: parsed.data.note ?? null,
        };
      }
      return {
        samples: formatSampleInfo([]),
        sample_set_id: "",
        note: "No sample snapshot built yet — run `bun run server/src/cli/snapshot.ts` to build one from live feeds.",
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
      if (sets.length === 0) {
        const snap = readSnapshotSamples()?.getSampleDomains;
        const parsed = snap ? z.object({
          sample_set_id: z.string(),
          categories: z.array(sampleDomainCategorySchema),
        }).safeParse(snap) : null;
        if (parsed?.success && parsed.data.categories.length > 0) {
          return parsed.data;
        }
      }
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
        const ans = await dohQuery(args.dohUrl, PROBE_DOMAIN, "A", undefined, { pinnedIps });
        if (hasRealA(ans)) {
          return { ok: true, message: `Endpoint answers — ${PROBE_DOMAIN} resolved to ${ans.ips.join(", ")}.` };
        }
        return { ok: false, message: `Endpoint responded but returned no real A record for ${PROBE_DOMAIN}.` };
      } catch (e) {
        return {
          ok: false,
          message: `Endpoint did not answer a DNS query: ${sanitizeDnsError(e)}`,
        };
      }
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

  listRuns: defineAction({
    request: z.object({ limit: z.number().int().positive().max(MAX_LIST_RUNS).default(200) }).default({ limit: 200 }),
    response: z.object({ runs: z.array(runSchema) }),
    async handler(db, args) {
      // 30-day retention enforced server-side (newest-per-provider kept) before
      // applying the caller's limit, so a provider with an older newest run is
      // never evicted by the row cap.
      const rows = await db
        .select(RUN_SUMMARY_COLUMNS)
        .from(schema.testRuns)
        .orderBy(desc(schema.testRuns.createdAt), desc(schema.testRuns.id));
      const retained = pruneRunsToRetention(rows.map(runToApi), Date.now());
      return { runs: retained.slice(0, args.limit) };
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
        // v5 categories only when at least one run actually has the detail
        // (pre-v5 runs have empty arrays and would diff as all-zero noise).
        ...((a.detail?.phishing?.length ?? 0) > 0 || (b.detail?.phishing?.length ?? 0) > 0
          ? (["phishing"] as Array<keyof RunDetail>)
          : []),
        ...((a.detail?.adult?.length ?? 0) > 0 || (b.detail?.adult?.length ?? 0) > 0
          ? (["adult"] as Array<keyof RunDetail>)
          : []),
        ...((a.detail?.correctness?.length ?? 0) > 0 || (b.detail?.correctness?.length ?? 0) > 0
          ? (["correctness"] as Array<keyof RunDetail>)
          : []),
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
        const isHit = (status: string | undefined) =>
          cat === "correctness"
            ? status === "nxdomain" || status === "passed" || status === "correct"
            : status === "blocked";
        for (const [domain, status] of aMap) {
          const bs = bMap.get(domain);
          if (isHit(status) && !isHit(bs)) onlyA.push(domain);
          if (isHit(status) && isHit(bs)) bothBlocked++;
          if (cat !== "correctness" && status === "allowed" && bs === "allowed") bothAllowed++;
          if (cat === "correctness" && !isHit(status) && status !== "error" && bs !== undefined && !isHit(bs) && bs !== "error") {
            bothAllowed++;
          }
        }
        for (const [domain, status] of bMap) {
          if (isHit(status) && !isHit(aMap.get(domain))) onlyB.push(domain);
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
        .select(RUN_SUMMARY_COLUMNS)
        .from(schema.testRuns)
        .orderBy(desc(schema.testRuns.createdAt), desc(schema.testRuns.id));
      const api = pruneRunsToRetention(rows.map(runToApi), Date.now()).slice(0, MAX_LIST_RUNS);
      const header =
        "id,label,provider_key,score,band,scope,score_status,scoring_version,runner_config_version,throttle_retries,security,privacy,performance,latency_median_ms,latency_p95_ms,latency_connect_ms,latency_p90_ms,latency_warm_median_ms,latency_uncached_median_ms,latency_pop,latency_probe_failures,ads,trackers,malware,phishing,adult,nrd,correctness,protocol_points,tier1_blocked,tier2_blocked,dnssec_pass,dnssec_level,error_rate,score_flags,sample_set_id,created_at";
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
          `${r.phishing_blocked}/${r.phishing_tested}`,
          `${r.adult_blocked}/${r.adult_tested}`,
          `${r.nrd_blocked}/${r.nrd_tested}`,
          `${r.correctness_passed}/${r.correctness_tested}`,
          r.protocol_points ?? "",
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
          // v5 scores catalog unfiltered providers on the unfiltered
          // track; baseline counts are still partial via the core gates
          // (no latency/correctness/adult/phishing measurement).
          isControl: false,
          track: groupTrackFor(def.scope, def.group),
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

  probeProtocols: defineAction({
    request: z.object({
      providerKey: z.string().min(1).max(80),
      domain: z.string().trim().min(3).max(253).default(PROBE_DOMAIN),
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
      const domain = normalizeDomain(args.domain) ?? PROBE_DOMAIN;
      const probes = await probeProviderProtocols(def, domain);
      return { provider_key: def.key, label: def.label, domain, probes };
    },
  }),

};

export type ActionName = keyof typeof Actions;
