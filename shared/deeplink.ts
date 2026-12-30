export type TabKey = "leaderboard" | "compare" | "history" | "samples" | "methodology";
export type SortField = "score" | "ads" | "trackers" | "malware" | "latency" | "when";
export type SortDir = "asc" | "desc";

export const VALID_TABS = new Set<TabKey>([
  "leaderboard",
  "compare",
  "history",
  "samples",
  "methodology",
]);

export const VALID_SORT_FIELDS = new Set<SortField>([
  "score",
  "ads",
  "trackers",
  "malware",
  "latency",
  "when",
]);

export function defaultSortDir(field: SortField): SortDir {
  return field === "latency" ? "asc" : "desc";
}

export interface UrlState {
  tab: TabKey;
  search: string;
  groupFilter: string;
  sortField: SortField;
  sortDir: SortDir;
  resolverKey: string | null;
  compareIds: number[];
  compareKeys: string[];
  trendKey: string;
  diffPair: [number, number] | null;
  detailRunId: number | null;
  batchId: string | null;
  sampleCategory: string | null;
}

const DEFAULT_STATE: UrlState = {
  tab: "leaderboard",
  search: "",
  groupFilter: "all",
  sortField: "score",
  sortDir: "desc",
  resolverKey: null,
  compareIds: [],
  compareKeys: [],
  trendKey: "",
  diffPair: null,
  detailRunId: null,
  batchId: null,
  sampleCategory: null,
};

function parsePositiveIntList(raw: string | null, max: number): number[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0)
    .slice(0, max);
}

function parseKeyList(raw: string | null, max: number): string[] {
  if (!raw) return [];
  return [...new Set(raw.split(",").map((s) => s.trim()).filter(Boolean))].slice(0, max);
}

export function parseUrlState(searchStr: string): UrlState {
  try {
    const sp = new URLSearchParams(searchStr);
    const rawTab = sp.get("tab") as TabKey | null;
    const tab: TabKey = rawTab && VALID_TABS.has(rawTab) ? rawTab : "leaderboard";
    const search = sp.get("q") ?? "";
    const groupFilter = sp.get("group") ?? "all";

    const rawSort = sp.get("sort") as SortField | null;
    const sortField: SortField = rawSort && VALID_SORT_FIELDS.has(rawSort) ? rawSort : "score";
    const rawDir = sp.get("dir");
    const sortDir: SortDir =
      rawDir === "asc" || rawDir === "desc" ? rawDir : defaultSortDir(sortField);

    const rawResolver = sp.get("resolver")?.trim() ?? "";
    const resolverKey = rawResolver || null;

    const compareIds = parsePositiveIntList(sp.get("compare"), 4);
    const compareKeys = parseKeyList(sp.get("vs"), 4);
    const trendKey = sp.get("trend")?.trim() ?? "";

    const diffInts = parsePositiveIntList(sp.get("diff"), 2);
    const diffPair: [number, number] | null =
      diffInts.length === 2 ? [diffInts[0]!, diffInts[1]!] : null;

    const runParam = Number(sp.get("run"));
    const detailRunId = Number.isInteger(runParam) && runParam > 0 ? runParam : null;

    const rawBatch = sp.get("batch")?.trim() ?? "";
    const batchId = rawBatch || null;

    const rawSample = sp.get("sample")?.trim() ?? "";
    const sampleCategory = rawSample || null;

    return {
      tab,
      search,
      groupFilter,
      sortField,
      sortDir,
      resolverKey,
      compareIds,
      compareKeys,
      trendKey,
      diffPair,
      detailRunId,
      batchId,
      sampleCategory,
    };
  } catch {
    return { ...DEFAULT_STATE };
  }
}

export function buildSearchParams(state: Partial<UrlState>): URLSearchParams {
  const sp = new URLSearchParams();
  if (state.tab && state.tab !== "leaderboard") sp.set("tab", state.tab);
  if (state.search?.trim()) sp.set("q", state.search.trim());
  if (state.groupFilter && state.groupFilter !== "all") sp.set("group", state.groupFilter);
  if (state.sortField && state.sortField !== "score") {
    sp.set("sort", state.sortField);
    if (state.sortDir && state.sortDir !== defaultSortDir(state.sortField)) {
      sp.set("dir", state.sortDir);
    }
  } else if (state.sortDir === "asc") {
    sp.set("sort", "score");
    sp.set("dir", "asc");
  }
  if (state.resolverKey?.trim()) sp.set("resolver", state.resolverKey.trim());
  if (state.compareIds && state.compareIds.length > 0) {
    sp.set("compare", state.compareIds.slice(0, 4).join(","));
  }
  if (state.compareKeys && state.compareKeys.length > 0) {
    sp.set("vs", state.compareKeys.slice(0, 4).join(","));
  }
  if (state.trendKey?.trim()) sp.set("trend", state.trendKey.trim());
  if (state.diffPair) sp.set("diff", `${state.diffPair[0]},${state.diffPair[1]}`);
  if (state.detailRunId !== null && state.detailRunId !== undefined && state.detailRunId > 0) {
    sp.set("run", String(state.detailRunId));
  }
  if (state.batchId?.trim()) sp.set("batch", state.batchId.trim());
  if (state.sampleCategory?.trim()) sp.set("sample", state.sampleCategory.trim());
  return sp;
}
