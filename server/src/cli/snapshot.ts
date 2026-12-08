import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { Actions } from "../actions";
import { initDatabase } from "../db";
import { drainQueue } from "../queue/scheduler";

async function main() {
  const { db, sqlite } = initDatabase();
  try {
    console.log("[snapshot] Building/refreshing sample sets…");
    const samples = await Actions.refreshSamples.handler(db, { force: true });
    console.log(`[snapshot] Sample set: ${samples.sample_set_id}`);

    console.log("[snapshot] Enqueueing baseline pass for all catalog providers…");
    const enq = await Actions.baselineAll.handler(db, {});
    console.log(`[snapshot] Enqueued ${enq.enqueued} providers (skipped ${enq.skipped_duplicates})`);

    console.log("[snapshot] Draining queue with 2 workers…");
    await Promise.all([drainQueue(db), drainQueue(db)]);

    const catalog = await Actions.getCatalog.handler(db, {});
    const sampleInfo = await Actions.getSampleInfo.handler(db, {});
    const listRuns = await Actions.listRuns.handler(db, { limit: 300 });

    const outPath = resolve(process.cwd(), "data.json");
    writeFileSync(
      outPath,
      JSON.stringify({ getCatalog: catalog, getSampleInfo: sampleInfo, listRuns }, null, 2),
      "utf8",
    );
    console.log(`[snapshot] Wrote ${listRuns.runs.length} runs to ${outPath}`);
  } finally {
    sqlite.close();
  }
}

void main();
