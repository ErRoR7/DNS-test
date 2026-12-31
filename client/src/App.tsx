import {
  lazy,
  Suspense,
  useEffect,
  useMemo,
  useState,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
} from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  clearAccessToken,
  hasAccessToken,
  isStaticMode,
  subscribeAccessToken,
  subscribeStaticMode,
} from "./api";
import { SCORING_VERSION } from "../../shared/scoring";
import { clearLocalRuns, getLocalRuns } from "./localRuns";
import { selectLatestRuns } from "./format";
import { buildRelativeUrl, defaultSortDir, parseUrlState, type SortDir, type SortField, type TabKey } from "./deeplink";
import { MAX_LIST_RUNS } from "../../shared/retention";
const CompareView = lazy(() =>
  import("./components/CompareView").then((m) => ({ default: m.CompareView })),
);
const HistoryView = lazy(() =>
  import("./components/HistoryView").then((m) => ({ default: m.HistoryView })),
);
import { LeaderboardView } from "./components/LeaderboardView";
const MethodologyView = lazy(() =>
  import("./components/MethodologyView").then((m) => ({ default: m.MethodologyView })),
);
const SamplesView = lazy(() =>
  import("./components/SamplesView").then((m) => ({ default: m.SamplesView })),
);

const TAB_ORDER: TabKey[] = [
  "leaderboard",
  "compare",
  "history",
  "samples",
  "methodology",
];

function readInitialTheme(): "dark" | "light" {
  try {
    const saved = localStorage.getItem("dns-test:theme:v1");
    if (saved === "light" || saved === "dark") return saved;
  } catch { /* ignore */ }
  return "dark";
}

function readInitialUrlState() {
  try {
    return parseUrlState(window.location.search);
  } catch {
    return parseUrlState("");
  }
}

export function App() {
  const queryClient = useQueryClient();
  const initial = useMemo(readInitialUrlState, []);
  const [tab, setTab] = useState<TabKey>(initial.tab);
  const [theme, setTheme] = useState<"dark" | "light">(readInitialTheme);
  const [search, setSearch] = useState(initial.search);
  const [groupFilter, setGroupFilter] = useState(initial.groupFilter);
  const [sortField, setSortField] = useState<SortField>(initial.sortField);
  const [sortDir, setSortDir] = useState<SortDir>(initial.sortDir);
  const [selectedProviderKey, setSelectedProviderKey] = useState<string | null>(initial.resolverKey);
  const [staticMode, setStaticMode] = useState(() => isStaticMode());
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [compareIds, setCompareIds] = useState<number[]>(initial.compareIds);
  const [compareKeys, setCompareKeys] = useState<string[]>(initial.compareKeys);
  const [trendKey, setTrendKey] = useState<string>(initial.trendKey);
  const [detailRunId, setDetailRunId] = useState<number | null>(initial.detailRunId);
  const [diffPair, setDiffPair] = useState<[number, number] | null>(initial.diffPair);
  const [selectedBatchId, setSelectedBatchId] = useState<string | null>(initial.batchId);
  const [selectedSampleCategory, setSelectedSampleCategory] = useState<string | null>(
    initial.sampleCategory,
  );
  const [domainsRequested, setDomainsRequested] = useState(initial.sampleCategory !== null);
  const [tokenSaved, setTokenSaved] = useState(() => hasAccessToken());

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("dns-test:theme:v1", theme);
    } catch { /* ignore */ }
  }, [theme]);

  // Sync key view state to shareable URL query params (omitting defaults and
  // scoping each param to its owning tab so unrelated params never leak).
  useEffect(() => {
    try {
      const nextUrl = buildRelativeUrl(
        {
          tab,
          search: tab === "leaderboard" ? search : "",
          groupFilter: tab === "leaderboard" ? groupFilter : "all",
          sortField: tab === "leaderboard" ? sortField : "score",
          sortDir: tab === "leaderboard" ? sortDir : "desc",
          resolverKey: tab === "leaderboard" ? selectedProviderKey : null,
          compareIds: tab === "history" ? compareIds : [],
          compareKeys: tab === "compare" ? compareKeys : [],
          trendKey: tab === "history" ? trendKey : "",
          diffPair: tab === "history" ? diffPair : null,
          detailRunId: tab === "history" ? detailRunId : null,
          batchId: tab === "history" ? selectedBatchId : null,
          sampleCategory: tab === "samples" ? selectedSampleCategory : null,
        },
        window.location.hash,
      );
      window.history.replaceState(null, "", nextUrl);
    } catch { /* ignore */ }
  }, [
    tab,
    search,
    groupFilter,
    sortField,
    sortDir,
    selectedProviderKey,
    compareIds,
    compareKeys,
    trendKey,
    diffPair,
    detailRunId,
    selectedBatchId,
    selectedSampleCategory,
  ]);

  // Scroll to #hash target on initial load (and after lazy tabs mount) or hashchange.
  useEffect(() => {
    let rafId = 0;
    const scrollToHash = () => {
      const rawHash = window.location.hash.replace(/^#/, "");
      if (!rawHash) return;
      let targetId = rawHash;
      try {
        targetId = decodeURIComponent(rawHash);
      } catch { /* keep raw */ }
      let attempts = 0;
      const tryScroll = () => {
        const el = document.getElementById(targetId);
        if (el) {
          const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
          el.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
          return;
        }
        if (attempts++ < 40) rafId = requestAnimationFrame(tryScroll);
      };
      tryScroll();
    };
    scrollToHash();
    window.addEventListener("hashchange", scrollToHash);
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("hashchange", scrollToHash);
    };
  }, [tab]);

  useEffect(() => subscribeStaticMode(() => setStaticMode(isStaticMode())), []);

  // A 401 prompt may have saved (or cleared) the access token; keep the
  // clear-token affordance in sync in real time.
  useEffect(() => {
    setTokenSaved(hasAccessToken());
    return subscribeAccessToken(() => setTokenSaved(hasAccessToken()));
  }, []);

  // Close the mobile "More" menu on Escape or outside click.
  useEffect(() => {
    const closeMenus = () => {
      document.querySelectorAll<HTMLDetailsElement>("details.header-more-mobile[open]").forEach((el) => {
        el.removeAttribute("open");
      });
    };
    const onKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") closeMenus();
    };
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      document.querySelectorAll<HTMLDetailsElement>("details.header-more-mobile[open]").forEach((el) => {
        if (!target || !el.contains(target)) el.removeAttribute("open");
      });
    };
    window.addEventListener("keydown", onKeyDown);
    document.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  // In live server mode, subscribe to Server-Sent Events for real-time queue/run updates
  useEffect(() => {
    const isPagesHost =
      typeof window !== "undefined" && window.location.hostname.endsWith(".github.io");
    if (staticMode || isPagesHost || typeof EventSource === "undefined") return;
    let es: EventSource | null = null;
    try {
      es = new EventSource("./api/events");
      es.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as { type?: string };
          if (msg.type === "runs") void queryClient.invalidateQueries({ queryKey: ["runs"] });
        } catch { /* ignore */ }
      };
    } catch { /* fallback to query polling */ }
    return () => {
      es?.close();
    };
  }, [staticMode, queryClient]);

  const catalogQ = useQuery({
    queryKey: ["catalog"],
    queryFn: () => api.getCatalog({}),
  });

  const runsQ = useQuery({
    queryKey: ["runs"],
    queryFn: () => api.listRuns({ limit: MAX_LIST_RUNS }),
  });

  const samplesQ = useQuery({
    queryKey: ["samples"],
    queryFn: () => api.getSampleInfo({}),
  });

  const detailQ = useQuery({
    queryKey: ["run-detail", detailRunId],
    queryFn: () => api.getRunDetail({ runId: detailRunId ?? 0 }),
    enabled: detailRunId !== null,
  });

  const diffQ = useQuery({
    queryKey: ["run-diff", diffPair],
    queryFn: () => api.diffRuns({ runA: diffPair?.[0] ?? 0, runB: diffPair?.[1] ?? 0 }),
    enabled: diffPair !== null,
  });

  const sampleDomainsQ = useQuery({
    queryKey: ["sample-domains"],
    queryFn: () => api.getSampleDomains({}),
    enabled: domainsRequested,
  });

  const runs = useMemo(() => runsQ.data?.runs ?? [], [runsQ.data]);
  const providers = useMemo(() => catalogQ.data?.providers ?? [], [catalogQ.data]);
  const hasLocalRuns = useMemo(() => getLocalRuns().length > 0, [runs]);

  const activeRuns = useMemo(() => {
    if (providers.length === 0) return runs;
    const activeKeys = new Set(providers.map((p) => p.key));
    return runs.filter((r) => r.is_custom || activeKeys.has(r.provider_key));
  }, [runs, providers]);

  const latestByKey = useMemo(() => selectLatestRuns(activeRuns), [activeRuns]);

  const leaderboard = useMemo(() => {
    const latest = [...latestByKey.values()];
    return latest.sort((a, b) => {
      const sa = a.score ?? -1;
      const sb = b.score ?? -1;
      if (sb !== sa) return sb - sa;
      return (b.security_score ?? 0) - (a.security_score ?? 0);
    });
  }, [latestByKey]);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ["runs"] });
    void queryClient.invalidateQueries({ queryKey: ["samples"] });
  };

  const deleteRunMut = useMutation({
    mutationFn: (runId: number) => api.deleteRun({ runId }),
    onSuccess: invalidateAll,
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const switchTab = (next: TabKey) => {
    if (next === tab) return;
    if (window.location.hash) {
      try {
        window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
      } catch { /* ignore */ }
    }
    if (tab === "leaderboard") setSelectedProviderKey(null);
    if (tab === "samples") setSelectedSampleCategory(null);
    setTab(next);
  };

  const goHome = (e: ReactMouseEvent<HTMLAnchorElement>) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    setTab("leaderboard");
    setSearch("");
    setGroupFilter("all");
    setSortField("score");
    setSortDir(defaultSortDir("score"));
    setSelectedProviderKey(null);
    setCompareIds([]);
    setCompareKeys([]);
    setTrendKey("");
    setDetailRunId(null);
    setDiffPair(null);
    setSelectedBatchId(null);
    setSelectedSampleCategory(null);
    if (window.location.hash) {
      try {
        window.history.replaceState(null, "", window.location.pathname);
      } catch { /* ignore */ }
    }
    const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
  };

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="header-inner">
          <div className="header-row">
            <a
              className="brand brand-home"
              href="./"
              title="Go to home (top of Leaderboard)"
              onClick={goHome}
            >
              <h1>DNS Testing Tool</h1>
              <span className="brand-sub">RFC 8484 DoH · Scoring v{SCORING_VERSION}</span>
            </a>
            <div className="header-actions">
              <div className="header-secondary-desktop">
                {hasLocalRuns && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    title="Clear locally saved runs and show only the daily GitHub snapshot"
                    onClick={() => {
                      clearLocalRuns();
                      invalidateAll();
                    }}
                  >
                    Clear local runs
                  </button>
                )}
                {tokenSaved && !staticMode && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    title="Remove the saved server access token from this browser"
                    onClick={() => {
                      clearAccessToken();
                      setTokenSaved(false);
                      setStatusNotice("Saved access token cleared.");
                    }}
                  >
                    Clear token
                  </button>
                )}
              </div>
              {(hasLocalRuns || (tokenSaved && !staticMode)) && (
                <details className="header-more-mobile">
                  <summary className="btn btn-sm" aria-label="More actions">
                    More ▾
                  </summary>
                  <div className="header-more-menu">
                    {hasLocalRuns && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={(e) => {
                          clearLocalRuns();
                          invalidateAll();
                          e.currentTarget.closest("details")?.removeAttribute("open");
                        }}
                      >
                        Clear local runs
                      </button>
                    )}
                    {tokenSaved && !staticMode && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={(e) => {
                          clearAccessToken();
                          setTokenSaved(false);
                          setStatusNotice("Saved access token cleared.");
                          e.currentTarget.closest("details")?.removeAttribute("open");
                        }}
                      >
                        Clear token
                      </button>
                    )}
                  </div>
                </details>
              )}
              <a
                className="btn btn-sm"
                href="https://github.com/ErRoR7/DNS-test"
                target="_blank"
                rel="noreferrer"
                title="View this project on GitHub"
                aria-label="View this project on GitHub (opens in a new tab)"
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                  <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
                </svg>
                <span className="hide-xs">GitHub</span>
              </a>
              <button
                type="button"
                className="btn btn-sm"
                title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              >
                {theme === "dark" ? (
                  <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <circle cx="8" cy="8" r="3" />
                    <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1" />
                  </svg>
                ) : (
                  <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M13.5 9.8A5.5 5.5 0 0 1 6.2 2.5a5.5 5.5 0 1 0 7.3 7.3Z" />
                  </svg>
                )}
                <span className="hide-xs">{theme === "dark" ? "Light" : "Dark"}</span>
              </button>
            </div>
          </div>

          <div className="tab-nav-wrap">
          <nav
            className="tab-nav"
            aria-label="Primary sections"
            role="tablist"
            onKeyDown={(e: KeyboardEvent<HTMLElement>) => {
              // WAI-ARIA tabs pattern, automatic activation: arrows move and
              // select, Home/End jump to the ends.
              const idx = TAB_ORDER.indexOf(tab);
              let next: TabKey | null = null;
              if (e.key === "ArrowRight") next = TAB_ORDER[(idx + 1) % TAB_ORDER.length] ?? null;
              else if (e.key === "ArrowLeft")
                next = TAB_ORDER[(idx - 1 + TAB_ORDER.length) % TAB_ORDER.length] ?? null;
              else if (e.key === "Home") next = TAB_ORDER[0] ?? null;
              else if (e.key === "End") next = TAB_ORDER[TAB_ORDER.length - 1] ?? null;
              if (next) {
                e.preventDefault();
                switchTab(next);
                document.getElementById(`tab-${next}`)?.focus();
              }
            }}
          >
            {(
              [
                { key: "leaderboard", label: "Leaderboard", count: leaderboard.length },
                { key: "compare", label: "Compare" },
                { key: "history", label: "History & Trends", count: activeRuns.length },
                { key: "samples", label: "Sample Sets", count: samplesQ.data?.samples.length ?? 0 },
                { key: "methodology", label: "Methodology" },
              ] as Array<{ key: TabKey; label: string; count?: number }>
            ).map((item) => (
              <button
                key={item.key}
                type="button"
                id={`tab-${item.key}`}
                role="tab"
                aria-selected={tab === item.key}
                aria-controls={`tabpanel-${item.key}`}
                tabIndex={tab === item.key ? 0 : -1}
                className={`tab-btn${tab === item.key ? " active" : ""}`}
                onClick={() => switchTab(item.key)}
              >
                {item.label}
                {item.count !== undefined && <span className="tab-count">{item.count}</span>}
              </button>
            ))}
          </nav>
          </div>
        </div>
      </header>

      <main className="main-content">
        {actionError && (
          <div className="banner banner-red" role="alert">
            <span>{actionError}</span>
            <button type="button" className="btn btn-sm" onClick={() => setActionError(null)}>
              Dismiss
            </button>
          </div>
        )}

        {statusNotice && (
          <div className="banner" role="status">
            <span>{statusNotice}</span>
            <button type="button" className="btn btn-sm" onClick={() => setStatusNotice(null)}>
              Dismiss
            </button>
          </div>
        )}

        <div role="tabpanel" id={`tabpanel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0}>
        <Suspense fallback={<div className="empty-box" role="status">Loading…</div>}>
        {tab === "leaderboard" && (
          <LeaderboardView
            leaderboard={leaderboard}
            allRuns={activeRuns}
            providers={providers}
            activeSetId={samplesQ.data?.sample_set_id ?? ""}
            isLoading={runsQ.isPending}
            search={search}
            groupFilter={groupFilter}
            sortField={sortField}
            sortDir={sortDir}
            selectedProviderKey={selectedProviderKey}
            onSearchChange={setSearch}
            onGroupFilterChange={setGroupFilter}
            onSortChange={(field, dir) => {
              setSortField(field);
              setSortDir(dir);
            }}
            onSelectProviderKey={setSelectedProviderKey}
            onInspectRun={(runId) => {
              setDetailRunId(runId);
              try {
                window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}#detail`);
              } catch { /* ignore */ }
              setTab("history");
            }}
          />
        )}

        {tab === "compare" && (
          <CompareView
            providers={providers}
            latestByKey={latestByKey}
            selectedKeys={compareKeys}
            onSelectKeys={setCompareKeys}
          />
        )}

        {tab === "history" && (
          <HistoryView
            runs={activeRuns}
            providers={providers}
            staticMode={staticMode}
            isLoading={runsQ.isPending}
            compareIds={compareIds}
            onToggleCompare={(runId, checked) => {
              setCompareIds((prev) => (checked ? [...prev.slice(-3), runId] : prev.filter((id) => id !== runId)));
            }}
            trendKey={trendKey}
            onTrendKeyChange={setTrendKey}
            selectedBatchId={selectedBatchId}
            onSelectBatchId={setSelectedBatchId}
            diffPair={diffPair}
            onSetDiffPair={setDiffPair}
            diffData={diffQ.data}
            diffPending={diffQ.isPending}
            diffError={diffQ.error instanceof Error ? diffQ.error : null}
            detailRunId={detailRunId}
            onSetDetailRunId={setDetailRunId}
            detailData={detailQ.data}
            detailPending={detailQ.isPending}
            detailError={detailQ.error instanceof Error ? detailQ.error : null}
            onDeleteRun={(id) => deleteRunMut.mutate(id)}
          />
        )}

        {tab === "samples" && (
          <SamplesView
            samples={samplesQ.data?.samples ?? []}
            sampleSetId={samplesQ.data?.sample_set_id ?? ""}
            sampleNote={samplesQ.data?.note ?? null}
            domainsData={sampleDomainsQ.data}
            domainsPending={sampleDomainsQ.isPending}
            domainsError={sampleDomainsQ.error instanceof Error ? sampleDomainsQ.error : null}
            domainsRequested={domainsRequested}
            selectedCategory={selectedSampleCategory}
            onSelectCategory={setSelectedSampleCategory}
            onRequestDomains={() => {
              setDomainsRequested(true);
              void queryClient.invalidateQueries({ queryKey: ["sample-domains"] });
            }}
          />
        )}

        {tab === "methodology" && <MethodologyView />}
        </Suspense>
        </div>
      </main>
    </div>
  );
}
