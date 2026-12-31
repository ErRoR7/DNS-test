/**
 * Historical-run retention: only the last 30 days are kept/served.
 *
 * Safeguard: the newest run per provider is always retained, even if it is
 * older than 30 days, so a stalled snapshot pipeline can never empty the
 * leaderboard. Everything else older than the window drops off.
 */
export const RETENTION_DAYS = 30;
export const RETENTION_MS = RETENTION_DAYS * 24 * 60 * 60 * 1000;
/** Shared row cap for listRuns/exportRuns/snapshot (covers 30d × 46 providers = ~1,380 runs). */
export const MAX_LIST_RUNS = 2000;

export interface RetainableRun {
  provider_key: string;
  created_at: string;
}

/** Cutoff epoch ms: runs created before this are outside the window. */
export function retentionCutoffMs(nowMs: number): number {
  return nowMs - RETENTION_MS;
}

/**
 * Filter runs to the 30-day window, always keeping the newest run per
 * provider. Input order is preserved (callers pass newest-first).
 * A run exactly 30 days old is kept; older than 30 days is dropped
 * (unless it is its provider's newest and permitted by `safeguardKeys`,
 * when supplied — restricting the safeguard to active catalog keys lets
 * retired providers age out naturally after 30 days).
 */
export function pruneRunsToRetention<T extends RetainableRun>(
  runs: T[],
  nowMs: number,
  safeguardKeys?: ReadonlySet<string>,
): T[] {
  if (!Number.isFinite(nowMs)) return [...runs];
  const cutoff = retentionCutoffMs(nowMs);
  const parsed = runs.map((r) => Date.parse(r.created_at));
  const newestIdxByProvider = new Map<string, number>();
  runs.forEach((r, i) => {
    const t = parsed[i]!;
    if (!Number.isFinite(t)) return;
    if (safeguardKeys && !safeguardKeys.has(r.provider_key)) return;
    const cur = newestIdxByProvider.get(r.provider_key);
    if (cur === undefined || t > parsed[cur]!) {
      newestIdxByProvider.set(r.provider_key, i);
    }
  });
  const safeguard = new Set(newestIdxByProvider.values());
  return runs.filter((_, i) => {
    const t = parsed[i]!;
    if (!Number.isFinite(t)) return false;
    return t >= cutoff || safeguard.has(i);
  });
}
