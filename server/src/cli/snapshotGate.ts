import { closeSync, fsyncSync, openSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

/**
 * Publish gate for the daily snapshot: data.json is only replaced when a
 * minimum share of the catalog actually completed against today's sample
 * set. A partial/timed-out/all-failed pass must fail the workflow loudly
 * and leave the previous snapshot untouched — never publish a degraded one.
 */
export const SNAPSHOT_MIN_COMPLETION_RATIO = 0.8;

export interface SnapshotGateResult {
  ok: boolean;
  completed: number;
  catalogSize: number;
  required: number;
  reason: string;
}

export function evaluateSnapshotGate(
  completed: number,
  catalogSize: number,
  minRatio = SNAPSHOT_MIN_COMPLETION_RATIO,
): SnapshotGateResult {
  const required = catalogSize > 0 ? Math.max(1, Math.ceil(catalogSize * minRatio)) : 1;
  if (catalogSize <= 0) {
    return { ok: false, completed, catalogSize, required, reason: "catalog is empty" };
  }
  if (completed < 1) {
    return { ok: false, completed, catalogSize, required, reason: "no provider completed" };
  }
  if (completed < required) {
    return {
      ok: false,
      completed,
      catalogSize,
      required,
      reason: `only ${completed}/${catalogSize} providers completed (need >= ${required}, ${Math.round(minRatio * 100)}%)`,
    };
  }
  return { ok: true, completed, catalogSize, required, reason: `${completed}/${catalogSize} providers completed` };
}

/** Distinct catalog providers with a complete scored run for the given sample set. */
export function countCompletedProviders(
  runs: Array<{ provider_key: string; status: string; score_status?: string | null; sample_set_id: string }>,
  sampleSetId: string,
  catalogKeys: ReadonlySet<string>,
): number {
  const done = new Set<string>();
  for (const r of runs) {
    if (r.sample_set_id !== sampleSetId || r.status !== "complete" || !catalogKeys.has(r.provider_key)) continue;
    // When score_status is provided, exclude unscored/incomplete runs from the publish gate.
    if (r.score_status !== undefined && r.score_status !== null && r.score_status !== "complete" && r.score_status !== "partial") {
      continue;
    }
    done.add(r.provider_key);
  }
  return done.size;
}

/** Atomic file replace: write tmp in the same directory, fsync, rename. */
export function writeFileAtomic(path: string, content: string): void {
  const tmp = join(dirname(path), `.${basename(path)}.tmp-${process.pid}`);
  try {
    // Open once in write mode so fsyncSync works on both POSIX and Windows
    // (Windows FlushFileBuffers rejects read-only handles with EPERM).
    const fd = openSync(tmp, "w");
    try {
      writeFileSync(fd, content, "utf8");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, path);
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* ignore cleanup error */ }
    throw err;
  }
}
