import type { DiffCategory, Run, RunDetail } from "../../shared/types";

/**
 * Locally saved runs (localStorage). Historical browser/My-DNS
 * runs remain viewable here; no tests execute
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
