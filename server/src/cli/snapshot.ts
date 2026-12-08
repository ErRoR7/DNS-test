import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { inArray } from "drizzle-orm";
import { Actions } from "../actions";
import { initDatabase } from "../db";
import * as schema from "../schema";
import { sleep } from "../engine/pacer";
import { ensureWorkersRunning, getActiveWorkers, reapStaleJobs } from "../queue/scheduler";

const MAX_WAIT_MS = 35 * 60 * 1000;

async function main() {
  const { db, sqlite } = initDatabase();
  try {
    console.log("[snapshot] Building/refreshing sample sets…");
    const samples = await Actions.refreshSamples.handler(db, { force: true });
    console.log(`[snapshot] Sample set: ${samples.sample_set_id}`);

    console.log("[snapshot] Enqueueing baseline pass for all catalog providers…");
    const enq = await Actions.baselineAll.handler(db, {});
    console.log(`[snapshot] Enqueued ${enq.enqueued} providers (skipped ${enq.skipped_duplicates})`);

    const startedAt = Date.now();
    let lastLogAt = 0;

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

      if (now - startedAt > MAX_WAIT_MS) {
        console.warn(`[snapshot] Reached ${MAX_WAIT_MS / 60000}m timeout with ${queued} queued / ${running} running`);
        break;
      }

      await sleep(2000);
    }

    const catalog = await Actions.getCatalog.handler(db, {});
    const sampleInfo = await Actions.getSampleInfo.handler(db, {});
    const rawRuns = await Actions.listRuns.handler(db, { limit: 2000 });

    // Retain up to 30 most recent snapshots per provider (plus custom runs) so
    // daily GitHub Actions refreshes preserve 30-day trends without unbounded growth.
    const MAX_PER_PROVIDER = 30;
    const perProviderCount = new Map<string, number>();
    const prunedRuns = rawRuns.runs.filter((r) => {
      const count = perProviderCount.get(r.provider_key) ?? 0;
      if (count >= MAX_PER_PROVIDER) return false;
      perProviderCount.set(r.provider_key, count + 1);
      return true;
    });
    const listRuns = { ...rawRuns, runs: prunedRuns };

    const todayRuns = listRuns.runs.filter((r) => r.sample_set_id === samples.sample_set_id);
    const completedToday = todayRuns.filter((r) => r.status === "complete").length;
    console.log(
      `[snapshot] Completed ${completedToday}/${todayRuns.length} runs for sample set ${samples.sample_set_id}`,
    );

    const outPath = resolve(process.cwd(), "data.json");
    writeFileSync(
      outPath,
      JSON.stringify({ getCatalog: catalog, getSampleInfo: sampleInfo, listRuns }, null, 2),
      "utf8",
    );
    console.log(`[snapshot] Wrote ${listRuns.runs.length} retained runs to ${outPath}`);
  } finally {
    sqlite.close();
  }
}

void main();
