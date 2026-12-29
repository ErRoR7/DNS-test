import { and, asc, eq } from "drizzle-orm";
import type { AppDb } from "../db";
import * as schema from "../schema";
import { CATALOG } from "../data/catalog";
import {
  fastRunnerFor,
  LEGACY_RUNNER,
  sleep,
  ThrottledAbortError,
  type PacerCaps,
  type RunnerConfig,
  type RunThrottleStats,
} from "../engine/pacer";
import { getSampleBuildsInFlight, getSamples, type SampleSet } from "../samples/store";
import { ClientError, resolveSafeDohUrl } from "../security/ssrf";
import { churnNoteFor, executeRun, type RunProgress, type RunTarget } from "../runner/execute";
import { sanitizeDnsError } from "../dns/dot";
import { emitEvent } from "./events";

export type JobRow = typeof schema.testJobs.$inferSelect;

export const STALE_HEARTBEAT_MS = 90 * 1000;
export const MAX_PENDING_JOBS = 60;
export const MAX_WORKERS = 2;
const CONTROLD_COOLDOWN_MS = 3000;

interface HostGroupRuntime {
  pausedUntil: number;
  consecutiveFloor: number;
  consecutiveTrips: number;
  halfOpen: boolean;
}

const hostGroupRuntime = new Map<string, HostGroupRuntime>();
let activeWorkers = 0;
let lastControldFinishedAt = 0;
let claimChain: Promise<unknown> = Promise.resolve();

export function getActiveWorkers(): number {
  return activeWorkers;
}

function withClaimLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = claimChain.then(fn, fn);
  claimChain = next.catch(() => undefined);
  return next;
}

function groupRuntime(group: string): HostGroupRuntime {
  let rt = hostGroupRuntime.get(group);
  if (!rt) {
    rt = { pausedUntil: 0, consecutiveFloor: 0, consecutiveTrips: 0, halfOpen: false };
    hostGroupRuntime.set(group, rt);
  }
  return rt;
}

function noteJobFinished(hostGroup: string, stats: RunThrottleStats | null): void {
  if (hostGroup === "controld") lastControldFinishedAt = Date.now();
  if (!stats) return;
  const rt = groupRuntime(hostGroup);
  if (stats.endedAtFloor) rt.consecutiveFloor++;
  else rt.consecutiveFloor = 0;

  if (stats.trippedBreaker || rt.consecutiveFloor >= 2) {
    rt.consecutiveTrips++;
    const pauseMs = rt.consecutiveTrips >= 2 ? 180_000 : 60_000;
    rt.pausedUntil = Date.now() + pauseMs;
    rt.halfOpen = true;
    rt.consecutiveFloor = 0;
  } else {
    rt.consecutiveTrips = 0;
  }
}

function parsePacerOverride(raw: string | null): (PacerCaps & { requeues?: number }) | null {
  if (!raw) return null;
  try {
    const o = JSON.parse(raw) as Partial<PacerCaps & { requeues?: number }>;
    if (typeof o.concurrency === "number" && typeof o.qps === "number" && typeof o.burst === "number") {
      return { concurrency: o.concurrency, qps: o.qps, burst: o.burst, requeues: o.requeues ?? 0 };
    }
  } catch { /* ignore */ }
  return null;
}

export function hostGroupOfJob(job: JobRow): string {
  if (job.isCustom === 1) return "custom";
  return CATALOG.find((p) => p.key === job.providerKey)?.hostGroup ?? "other";
}

export async function resolveQueueTarget(args: {
  providerKey?: string;
  dohUrl?: string;
  label?: string;
}): Promise<RunTarget> {
  if (args.providerKey) {
    const def = CATALOG.find((p) => p.key === args.providerKey);
    if (!def) throw new ClientError(`Unknown provider: ${args.providerKey}`);
    return {
      def,
      dohUrl: def.dohUrl,
      label: def.label,
      groupName: def.group,
      isCustom: 0,
      hostGroup: def.hostGroup,
    };
  }
  if (!args.dohUrl) throw new ClientError("Provide either a providerKey or a custom dohUrl.");
  const safe = await resolveSafeDohUrl(args.dohUrl);
  const cleanLabel = args.label?.trim() || new URL(args.dohUrl).hostname;
  return {
    dohUrl: args.dohUrl,
    pinnedIps: safe.pinnedIps,
    label: cleanLabel,
    groupName: "custom",
    isCustom: 1,
    hostGroup: "custom",
  };
}

export function interleaveByHostGroup<T>(
  items: T[],
  groupOf: (item: T) => string = (item) => (item as { hostGroup: string }).hostGroup,
): T[] {
  const buckets = new Map<string, T[]>();
  for (const item of items) {
    const g = groupOf(item);
    const arr = buckets.get(g);
    if (arr) arr.push(item);
    else buckets.set(g, [item]);
  }
  const queues = [...buckets.values()].sort((a, b) => b.length - a.length);
  const out: T[] = [];
  let remaining = true;
  while (remaining) {
    remaining = false;
    for (const q of queues) {
      const next = q.shift();
      if (next !== undefined) {
        out.push(next);
        if (q.length > 0) remaining = true;
      }
    }
  }
  return out;
}

export async function reapStaleJobs(db: AppDb): Promise<void> {
  const now = Date.now();
  const runningRows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.status, "running"));
  for (const j of runningRows) {
    const hb = j.heartbeatAt?.getTime() ?? j.startedAt?.getTime() ?? 0;
    if (now - hb > STALE_HEARTBEAT_MS) {
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Failed",
          error:
            "Worker stalled/crashed — no heartbeat for over 90 seconds. The job was failed so the queue can move on; re-run the test.",
          finishedAt: new Date(),
        })
        .where(and(eq(schema.testJobs.id, j.id), eq(schema.testJobs.status, "running")));
    }
  }
}

type ClaimResult =
  | { job: JobRow; queueEmpty: false; waitMs: number }
  | { job: null; queueEmpty: boolean; waitMs: number };

async function pickAndClaim(db: AppDb): Promise<ClaimResult> {
  const queuedRows = await db
    .select()
    .from(schema.testJobs)
    .where(eq(schema.testJobs.status, "queued"))
    .orderBy(asc(schema.testJobs.id));
  if (queuedRows.length === 0) return { job: null, queueEmpty: true, waitMs: 0 };

  const runningRows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.status, "running"));
  const now = Date.now();
  const fresh = runningRows.filter((j) => {
    const hb = j.heartbeatAt?.getTime() ?? j.startedAt?.getTime() ?? 0;
    return now - hb < STALE_HEARTBEAT_MS;
  });

  const claim = async (job: JobRow): Promise<ClaimResult> => {
    const claimed = await db
      .update(schema.testJobs)
      .set({ status: "running", startedAt: new Date(), heartbeatAt: new Date(), phase: "Preparing samples" })
      .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "queued")))
      .returning({ id: schema.testJobs.id });
    if (claimed.length === 0) return { job: null, queueEmpty: false, waitMs: 250 };
    return { job, queueEmpty: false, waitMs: 0 };
  };

  if (fresh.some((j) => j.runnerConfigVersion === "legacy")) {
    return { job: null, queueEmpty: false, waitMs: 1000 };
  }
  const firstLegacy = queuedRows.find((j) => j.runnerConfigVersion === "legacy");
  if (firstLegacy) {
    if (fresh.length > 0) return { job: null, queueEmpty: false, waitMs: 1000 };
    return claim(firstLegacy);
  }
  if (fresh.length >= MAX_WORKERS) return { job: null, queueEmpty: false, waitMs: 1000 };

  const runningGroups = new Set(fresh.map(hostGroupOfJob));
  const groupFree = (g: string) => !runningGroups.has(g);
  const groupPaused = (g: string) => groupRuntime(g).pausedUntil > Date.now();

  const cdJob = queuedRows.find((j) => hostGroupOfJob(j) === "controld");
  if (cdJob && groupFree("controld") && !groupPaused("controld")) {
    const sinceFinish = lastControldFinishedAt === 0 ? Number.POSITIVE_INFINITY : Date.now() - lastControldFinishedAt;
    if (sinceFinish >= CONTROLD_COOLDOWN_MS) return claim(cdJob);
    const alt = queuedRows.find((j) => {
      const g = hostGroupOfJob(j);
      return g !== "controld" && groupFree(g) && !groupPaused(g);
    });
    if (alt) return claim(alt);
    return { job: null, queueEmpty: false, waitMs: Math.max(250, CONTROLD_COOLDOWN_MS - sinceFinish) };
  }

  const next = queuedRows.find((j) => {
    const g = hostGroupOfJob(j);
    return groupFree(g) && !groupPaused(g);
  });
  if (next) return claim(next);
  return { job: null, queueEmpty: false, waitMs: 1000 };
}

/**
 * Re-validates a stored custom provider at job-run time (it may have been
 * queued/saved long ago and its DNS may now point somewhere private).
 * Returns pinned IPs for custom jobs, undefined for catalog jobs.
 */
export async function revalidateCustomJob(
  job: Pick<JobRow, "isCustom" | "dohUrl">,
  resolveFn?: (host: string) => Promise<string[]>,
): Promise<string[] | undefined> {
  if (job.isCustom !== 1) return undefined;
  return (await resolveSafeDohUrl(job.dohUrl, resolveFn)).pinnedIps;
}

async function runOneJob(db: AppDb, job: JobRow, setsCache: Map<string, SampleSet[]>): Promise<void> {
  const def = job.isCustom === 1 ? undefined : CATALOG.find((p) => p.key === job.providerKey);
  const target: RunTarget =
    job.isCustom === 1
      ? { dohUrl: job.dohUrl, label: job.label, groupName: "custom", isCustom: 1, hostGroup: "custom" }
      : {
          def,
          dohUrl: job.dohUrl,
          label: job.label,
          groupName: def?.group ?? "custom",
          isCustom: 0,
          hostGroup: def?.hostGroup ?? "other",
        };

  const override = parsePacerOverride(job.pacerOverride);
  let config: RunnerConfig;
  if (job.runnerConfigVersion === "legacy") {
    config = LEGACY_RUNNER;
  } else {
    const rt = groupRuntime(target.hostGroup);
    const half = rt.halfOpen;
    if (half) rt.halfOpen = false;
    config = fastRunnerFor(target.hostGroup, override, half);
  }

  let lastWrite = 0;
  let lastPhase = "";
  const writeProgress = async (p: RunProgress, force = false) => {
    const t = Date.now();
    if (!force && p.phase === lastPhase && t - lastWrite < 1500) return;
    lastWrite = t;
    lastPhase = p.phase;
    try {
      await db
        .update(schema.testJobs)
        .set({ phase: p.phase, queriesDone: p.done, queriesTotal: p.total, heartbeatAt: new Date() })
        .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "running")));
      emitEvent("queue");
    } catch { /* progress is best-effort */ }
  };

  // Periodic heartbeat keeps the job alive during long sample builds (>90s)
  const heartbeatTimer = setInterval(() => {
    void db
      .update(schema.testJobs)
      .set({ heartbeatAt: new Date() })
      .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "running")))
      .catch(() => {});
  }, 20_000);

  const statsBox: { current: RunThrottleStats | null } = { current: null };
  try {
    // Fail fast on a stored custom endpoint that now resolves private,
    // before spending minutes preparing samples. executeRun re-resolves
    // and pins again at fetch time.
    target.pinnedIps = await revalidateCustomJob(job);
    await writeProgress({ phase: "Preparing samples", done: 0, total: 0 }, true);
    let sets = setsCache.get(job.sampleSetId);
    if (!sets) {
      sets = await getSamples(db, false, job.sampleSetId || undefined);
      setsCache.set(job.sampleSetId, sets);
    }

    let customDomains: string[] | undefined;
    if (job.customDomainsJson) {
      try {
        const parsed = JSON.parse(job.customDomainsJson) as unknown;
        if (Array.isArray(parsed)) customDomains = parsed.filter((x): x is string => typeof x === "string");
      } catch { /* ignore corrupted JSON */ }
    }

    const row = await executeRun(
      db,
      target,
      sets,
      customDomains,
      (p) => {
        void writeProgress(p);
      },
      config,
      (s) => {
        statsBox.current = s;
      },
    );

    if (job.kind === "baseline") {
      const note = await churnNoteFor(sets);
      if (note) {
        await db.update(schema.testRuns).set({ churnNote: note }).where(eq(schema.testRuns.id, row.id));
      }
    }

    await db
      .update(schema.testJobs)
      .set({
        status: "complete",
        phase: "Done",
        runId: row.id,
        queriesDone: row.totalQueries,
        queriesTotal: row.totalQueries,
        throttleRetries: row.throttleRetries,
        finishedAt: new Date(),
        heartbeatAt: new Date(),
      })
      .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "running")));

    if (config.version === "fast") noteJobFinished(target.hostGroup, statsBox.current);
    else if (target.hostGroup === "controld") lastControldFinishedAt = Date.now();
  } catch (e) {
    if (e instanceof ThrottledAbortError) {
      const requeues = override?.requeues ?? 0;
      const willRequeue = requeues < 1;
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Throttled — no score published",
          error:
            e.message +
            (willRequeue
              ? " It has been re-queued once at the tail of the queue at reduced speed (3 concurrent / 8 QPS)."
              : " This was already the reduced-speed re-run, so it was not re-queued again."),
          throttleRetries: e.stats.throttleRetries,
          finishedAt: new Date(),
          heartbeatAt: new Date(),
        })
        .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "running")));
      if (willRequeue) {
        await db.insert(schema.testJobs).values({
          providerKey: job.providerKey,
          label: job.label,
          dohUrl: job.dohUrl,
          isCustom: job.isCustom,
          kind: job.kind,
          status: "queued",
          sampleSetId: job.sampleSetId,
          customHash: job.customHash,
          customDomainsJson: job.customDomainsJson,
          runnerConfigVersion: "fast",
          pacerOverride: JSON.stringify({ concurrency: 3, qps: 8, burst: 3, requeues: requeues + 1 }),
        });
      }
      noteJobFinished(target.hostGroup, e.stats);
    } else {
      const errMsg =
        e instanceof Error && (e.message.startsWith("Run aborted after ") || e.message.startsWith("Run exceeded the "))
          ? e.message
          : sanitizeDnsError(e);
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Failed",
          error: errMsg,
          throttleRetries: statsBox.current?.throttleRetries ?? job.throttleRetries,
          finishedAt: new Date(),
          heartbeatAt: new Date(),
        })
        .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "running")));
      if (config.version === "fast") noteJobFinished(target.hostGroup, statsBox.current);
      else if (target.hostGroup === "controld") lastControldFinishedAt = Date.now();
    }
  } finally {
    clearInterval(heartbeatTimer);
    emitEvent("queue");
    emitEvent("runs");
  }
}

let shutdownRequested = false;

export function requestShutdown(): void {
  shutdownRequested = true;
}

export async function waitForWorkersIdle(timeoutMs = 15_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (activeWorkers > 0 && Date.now() < deadline) {
    await sleep(100);
  }
  return activeWorkers === 0;
}

export async function drainQueue(db: AppDb): Promise<{ processed: number; busy: boolean }> {
  const setsCache = new Map<string, SampleSet[]>();
  let processed = 0;
  let idleWaitMs = 0;
  // Wait up to 4 minutes across sample builds or 180s host-group cooldown pauses
  // so workers do not exit while queued jobs are still waiting to run.
  const MAX_IDLE_WAIT_MS = 240_000;
  for (;;) {
    if (shutdownRequested) break;
    await reapStaleJobs(db);
    if (getSampleBuildsInFlight() > 0) {
      if (idleWaitMs >= MAX_IDLE_WAIT_MS) break;
      await sleep(1000);
      idleWaitMs += 1000;
      continue;
    }
    const pick = await withClaimLock(() => pickAndClaim(db));
    if (!pick.job) {
      if (pick.queueEmpty) break;
      if (idleWaitMs >= MAX_IDLE_WAIT_MS) break;
      const wait = Math.min(Math.max(pick.waitMs, 250), 2000);
      await sleep(wait);
      idleWaitMs += wait;
      continue;
    }
    idleWaitMs = 0;
    await runOneJob(db, pick.job, setsCache);
    processed++;
  }
  return { processed, busy: false };
}

/**
 * Spawns detached in-process background workers up to MAX_WORKERS so HTTP
 * endpoints return immediately without hitting request timeouts.
 */
export function ensureWorkersRunning(db: AppDb): { started: number; activeWorkers: number } {
  shutdownRequested = false;
  let started = 0;
  while (activeWorkers < MAX_WORKERS) {
    activeWorkers++;
    started++;
    void drainQueue(db)
      .catch((err) => {
        console.error("[queue] Worker error:", err);
      })
      .finally(() => {
        activeWorkers--;
      });
  }
  return { started, activeWorkers };
}
