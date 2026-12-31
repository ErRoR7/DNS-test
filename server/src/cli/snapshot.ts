import { resolve } from "node:path";
import { inArray } from "drizzle-orm";
import { Actions } from "../actions";
import { initDatabase } from "../db";
import * as schema from "../schema";
import { sleep } from "../engine/pacer";
import { ensureWorkersRunning, getActiveWorkers, reapStaleJobs, requestShutdown, waitForWorkersIdle } from "../queue/scheduler";
import { countCompletedProviders, evaluateSnapshotGate, writeFileAtomic } from "./snapshotGate";
import { MAX_LIST_RUNS, pruneRunsToRetention, RETENTION_DAYS } from "../../../shared/retention";

export const MAX_WAIT_MS = 35 * 60 * 1000;

/** Cap per category so data.json stays sane (Samples viewer shows ≤50 + show-all). */
export const SAMPLE_EXPORT_CAP = 60;

/**
 * Cap the getSampleDomains payload for data.json: the static site's
 * Samples viewer needs real validated sample domains, but not the full
 * sets. Deterministic head slice — the sets are already randomized at
 * sample-build time.
 */
export function capSampleDomainsForExport<T extends { category: string; domains: unknown[] }>(
  categories: T[],
): T[] {
  return categories.map((c) => ({ ...c, domains: c.domains.slice(0, SAMPLE_EXPORT_CAP) }));
}

/**
 * Optional hard deadline for this attempt (epoch ms), set by the refresh
 * workflow so a retry can never overrun the job budget: attempt 1 gets a
 * capped deadline, and a retry is only started when enough budget remains
 * for a full second attempt (see .github/workflows/refresh-benchmark.yml).
 */
export function snapshotDeadlineMs(raw: string | undefined): number | null {
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : null;
}

/** Wait budget for the provider pass: the 35m cap, truncated at the deadline. */
export function effectiveWaitMs(nowMs: number, deadlineMs: number | null, maxWaitMs = MAX_WAIT_MS): number {
  if (deadlineMs === null) return maxWaitMs;
  return Math.max(0, Math.min(maxWaitMs, deadlineMs - nowMs));
}

/**
 * The in-process sample-refresh retry is only worthwhile with real budget
 * left; near the deadline it would just burn the retry window the workflow
 * is reserving for a fresh-DB second attempt.
 */
export function sampleRefreshRetryAllowed(nowMs: number, deadlineMs: number | null): boolean {
  return deadlineMs === null || deadlineMs - nowMs > 10 * 60 * 1000;
}

async function main(): Promise<number> {
  const deadlineMs = snapshotDeadlineMs(process.env.SNAPSHOT_DEADLINE_EPOCH_MS);
  if (deadlineMs !== null) {
    console.log(`[snapshot] Attempt deadline: ${new Date(deadlineMs).toISOString()}`);
  }
  const { db, sqlite } = initDatabase();
  try {
    console.log("[snapshot] Building/refreshing sample sets…");
    // One retry: in CI the DB is fresh, so a transient feed/control blip
    // would otherwise abort the whole daily snapshot with no fallback set.
    let samples: Awaited<ReturnType<typeof Actions.refreshSamples.handler>>;
    try {
      samples = await Actions.refreshSamples.handler(db, { force: true });
    } catch (err) {
      if (!sampleRefreshRetryAllowed(Date.now(), deadlineMs)) {
        console.warn("[snapshot] Sample refresh failed with <10m of attempt budget left; not retrying in-process.");
        throw err;
      }
      console.warn(`[snapshot] Sample refresh failed (${err instanceof Error ? err.message : String(err)}); retrying once in 30s…`);
      await sleep(30_000);
      samples = await Actions.refreshSamples.handler(db, { force: true });
    }
    console.log(`[snapshot] Sample set: ${samples.sample_set_id}`);

    if (deadlineMs !== null && Date.now() >= deadlineMs) {
      throw new Error("Attempt deadline reached before the provider pass; aborting without writing data.json.");
    }
    console.log("[snapshot] Enqueueing baseline pass for all catalog providers…");
    const enq = await Actions.baselineAll.handler(db, {});
    console.log(`[snapshot] Enqueued ${enq.enqueued} providers (skipped ${enq.skipped_duplicates})`);

    const startedAt = Date.now();
    const waitBudgetMs = effectiveWaitMs(startedAt, deadlineMs);
    let lastLogAt = 0;
    let timedOut = false;

    for (;;) {
      await reapStaleJobs(db);
      const activeJobs = await db
        .select({ id: schema.testJobs.id, status: schema.testJobs.status, label: schema.testJobs.label })
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]));

      const queued = activeJobs.filter((j) => j.status === "queued").length;
      const running = activeJobs.filter((j) => j.status === "running").length;
      const workers = getActiveWorkers();

      if (queued === 0 && running === 0 && workers === 0) {
        break;
      }

      if (queued > 0) {
        ensureWorkersRunning(db);
      }

      const now = Date.now();
      if (now - lastLogAt >= 15_000) {
        lastLogAt = now;
        const elapsedSec = Math.round((now - startedAt) / 1000);
        const runningLabels = activeJobs
          .filter((j) => j.status === "running")
          .map((j) => j.label)
          .join(", ");
        console.log(
          `[snapshot] +${elapsedSec}s — queued: ${queued}, running: ${running} (${runningLabels || "none"}), workers: ${workers}`,
        );
      }

      if (now - startedAt > waitBudgetMs) {
        console.warn(
          `[snapshot] Reached ${Math.round(waitBudgetMs / 60000)}m wait budget` +
            `${waitBudgetMs < MAX_WAIT_MS ? " (attempt deadline)" : ""} with ${queued} queued / ${running} running`,
        );
        timedOut = true;
        requestShutdown();
        break;
      }

      await sleep(2000);
    }

    const catalog = await Actions.getCatalog.handler(db, {});
    const sampleInfo = await Actions.getSampleInfo.handler(db, {});
    const sampleDomainsRaw = await Actions.getSampleDomains.handler(db, {});
    const getSampleDomains = {
      sample_set_id: sampleDomainsRaw.sample_set_id,
      categories: capSampleDomainsForExport(sampleDomainsRaw.categories),
    };
    const nowMs = Date.now();
    const catalogKeys = new Set(catalog.providers.map((p) => p.key));
    const rawRuns = await Actions.listRuns.handler(db, { limit: MAX_LIST_RUNS });
    const allDbRuns = await db
      .select({
        id: schema.testRuns.id,
        provider_key: schema.testRuns.providerKey,
        created_at: schema.testRuns.createdAt,
      })
      .from(schema.testRuns);
    const dbRetainable = allDbRuns.map((r) => ({
      id: r.id,
      provider_key: r.provider_key,
      created_at: r.created_at.toISOString(),
    }));
    const retainedDbRows = pruneRunsToRetention(dbRetainable, nowMs, catalogKeys);

    // 30-day retention: historical runs drop off after 30 days; only the
    // last 30 days are published. Safeguard: newest run per active catalog
    // provider is always kept so a stalled pipeline never empties the
    // leaderboard, while retired providers age out naturally after 30 days.
    const prunedRuns = pruneRunsToRetention(rawRuns.runs, nowMs, catalogKeys);
    console.log(
      `[snapshot] Retention (${RETENTION_DAYS}d): kept ${prunedRuns.length}/${rawRuns.runs.length} exported (${retainedDbRows.length}/${allDbRuns.length} DB rows)`,
    );
    const listRuns = { ...rawRuns, runs: prunedRuns };

    const completedToday = countCompletedProviders(listRuns.runs, samples.sample_set_id, catalogKeys);
    const gate = evaluateSnapshotGate(completedToday, catalog.providers.length);
    console.log(
      `[snapshot] Completed ${completedToday}/${catalog.providers.length} catalog providers for sample set ${samples.sample_set_id}` +
        (timedOut ? " (wait timed out)" : ""),
    );
    if (!gate.ok) {
      // Fail closed: previous data.json stays published, workflow goes red.
      console.error(`[snapshot] GATE FAILED: ${gate.reason}. NOT writing data.json.`);
      return 1;
    }

    // Prune the DB to match the published window (same safeguard).
    const retainedIds = new Set(retainedDbRows.map((r) => r.id));
    const staleIds = dbRetainable.filter((r) => !retainedIds.has(r.id)).map((r) => r.id);
    if (staleIds.length > 0) {
      await db.delete(schema.testRuns).where(inArray(schema.testRuns.id, staleIds));
      console.log(`[snapshot] Pruned ${staleIds.length} runs older than ${RETENTION_DAYS} days from DB`);
    }

    const outPath = resolve(process.cwd(), "data.json");
    writeFileAtomic(
      outPath,
      JSON.stringify({ getCatalog: catalog, getSampleInfo: sampleInfo, getSampleDomains, listRuns }, null, 2),
    );
    console.log(`[snapshot] Wrote ${listRuns.runs.length} retained runs to ${outPath}`);
    return 0;
  } finally {
    requestShutdown();
    const idle = await waitForWorkersIdle(15_000);
    if (idle) sqlite.close();
  }
}

if (import.meta.main) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error("[snapshot] FAILED:", err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
