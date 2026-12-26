import { lazy, Suspense, useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { Job, Run } from "../../shared/types";
import {
  api,
  clearAccessToken,
  hasAccessToken,
  isStaticMode,
  subscribeAccessToken,
  subscribeStaticMode,
} from "./api";
import { SCORING_VERSION } from "../../shared/scoring";
import { clearLocalRuns, getLocalRuns, importRunsLocally, retryFailedBrowserJobs, subscribeBrowserQueue } from "./browserRunner";
import { buildRunsCsv, downloadFile } from "./format";
const CompareView = lazy(() =>
  import("./components/CompareView").then((m) => ({ default: m.CompareView })),
);
const HistoryView = lazy(() =>
  import("./components/HistoryView").then((m) => ({ default: m.HistoryView })),
);
import { LeaderboardView } from "./components/LeaderboardView";
const LookupView = lazy(() =>
  import("./components/LookupView").then((m) => ({ default: m.LookupView })),
);
const MethodologyView = lazy(() =>
  import("./components/MethodologyView").then((m) => ({ default: m.MethodologyView })),
);
const MyDnsView = lazy(() =>
  import("./components/MyDnsView").then((m) => ({ default: m.MyDnsView })),
);
import { ProvidersView } from "./components/ProvidersView";
import { QueuePanel } from "./components/QueuePanel";
const SamplesView = lazy(() =>
  import("./components/SamplesView").then((m) => ({ default: m.SamplesView })),
);

type TabKey = "leaderboard" | "compare" | "my-dns" | "providers" | "lookup" | "history" | "samples" | "methodology";
const VALID_TABS = new Set<TabKey>([
  "leaderboard",
  "compare",
  "my-dns",
  "providers",
  "lookup",
  "history",
  "samples",
  "methodology",
]);

const TAB_ORDER: TabKey[] = [
  "leaderboard",
  "compare",
  "my-dns",
  "providers",
  "lookup",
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

function readUrlState() {
  try {
    const sp = new URLSearchParams(window.location.search);
    const rawTab = sp.get("tab") as TabKey | null;
    const tab: TabKey = rawTab && VALID_TABS.has(rawTab) ? rawTab : "leaderboard";
    const search = sp.get("q") ?? "";
    const groupFilter = sp.get("group") ?? "all";
    const compareIds = (sp.get("compare") ?? "")
      .split(",")
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n) && n > 0)
      .slice(0, 4);
    const compareKeys = (sp.get("vs") ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 4);
    const runParam = Number(sp.get("run"));
    const detailRunId = Number.isInteger(runParam) && runParam > 0 ? runParam : null;
    return { tab, search, groupFilter, compareIds, compareKeys, detailRunId };
  } catch {
    return {
      tab: "leaderboard" as TabKey,
      search: "",
      groupFilter: "all",
      compareIds: [] as number[],
      compareKeys: [] as string[],
      detailRunId: null as number | null,
    };
  }
}

export function App() {
  const queryClient = useQueryClient();
  const initial = useMemo(readUrlState, []);
  const [tab, setTab] = useState<TabKey>(initial.tab);
  const [theme, setTheme] = useState<"dark" | "light">(readInitialTheme);
  const [search, setSearch] = useState(initial.search);
  const [groupFilter, setGroupFilter] = useState(initial.groupFilter);
  const [staticMode, setStaticMode] = useState(() => isStaticMode());
  const [actionError, setActionError] = useState<string | null>(null);
  const [customText, setCustomText] = useState("");
  const [cpMessage, setCpMessage] = useState<string | null>(null);
  const [compareIds, setCompareIds] = useState<number[]>(initial.compareIds);
  const [compareKeys, setCompareKeys] = useState<string[]>(initial.compareKeys);
  const [detailRunId, setDetailRunId] = useState<number | null>(initial.detailRunId);
  const [diffPair, setDiffPair] = useState<[number, number] | null>(null);
  const [domainsRequested, setDomainsRequested] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [tokenSaved, setTokenSaved] = useState(() => hasAccessToken());

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("dns-test:theme:v1", theme);
    } catch { /* ignore */ }
  }, [theme]);

  // Sync key view state to shareable URL query params
  useEffect(() => {
    try {
      const sp = new URLSearchParams();
      if (tab !== "leaderboard") sp.set("tab", tab);
      if (search.trim()) sp.set("q", search.trim());
      if (groupFilter !== "all") sp.set("group", groupFilter);
      if (compareIds.length > 0) sp.set("compare", compareIds.join(","));
      if (compareKeys.length > 0) sp.set("vs", compareKeys.join(","));
      if (detailRunId !== null) sp.set("run", String(detailRunId));
      const qs = sp.toString();
      const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`;
      window.history.replaceState(null, "", nextUrl);
    } catch { /* ignore */ }
  }, [tab, search, groupFilter, compareIds, compareKeys, detailRunId]);

  useEffect(() => subscribeStaticMode(() => setStaticMode(isStaticMode())), []);

  // A 401 prompt may have saved (or cleared) the access token; keep the
  // clear-token affordance in sync in real time.
  useEffect(() => {
    setTokenSaved(hasAccessToken());
    return subscribeAccessToken(() => setTokenSaved(hasAccessToken()));
  }, [actionError, staticMode]);

  // In static/browser mode, push instant updates from the in-browser queue runner
  useEffect(() => {
    return subscribeBrowserQueue(() => {
      void queryClient.invalidateQueries({ queryKey: ["queue"] });
      void queryClient.invalidateQueries({ queryKey: ["runs"] });
    });
  }, [queryClient]);

  // In live server mode, subscribe to Server-Sent Events for real-time queue/run updates
  useEffect(() => {
    if (staticMode || typeof EventSource === "undefined") return;
    let es: EventSource | null = null;
    try {
      es = new EventSource("./api/events");
      es.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as { type?: string };
          if (msg.type === "queue") void queryClient.invalidateQueries({ queryKey: ["queue"] });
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

  const queueQ = useQuery({
    queryKey: ["queue"],
    queryFn: () => api.getQueueStatus({}),
    refetchInterval: (q) => {
      if (staticMode) return false;
      const d = q.state.data;
      const active = d ? d.jobs.some((j) => j.status === "queued" || j.status === "running") : false;
      // SSE pushes updates immediately; slow fallback poll keeps state resilient
      return active ? 8000 : 30000;
    },
  });

  const queueJobs = useMemo(() => queueQ.data?.jobs ?? [], [queueQ.data]);
  const queueActive = queueJobs.some((j) => j.status === "queued" || j.status === "running");
  const anyRunning = queueJobs.some((j) => j.status === "running");
  const baselineActive = queueJobs.some(
    (j) => j.kind === "baseline" && (j.status === "queued" || j.status === "running"),
  );

  const runsQ = useQuery({
    queryKey: ["runs"],
    queryFn: () => api.listRuns({ limit: 300 }),
    refetchInterval: !staticMode && queueActive ? 10000 : false,
  });

  const samplesQ = useQuery({
    queryKey: ["samples"],
    queryFn: () => api.getSampleInfo({}),
  });

  const customsQ = useQuery({
    queryKey: ["customs"],
    queryFn: () => api.listCustomProviders({}),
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

  useEffect(() => {
    if (!anyRunning) return;
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyRunning]);

  const runs = useMemo(() => runsQ.data?.runs ?? [], [runsQ.data]);
  const providers = useMemo(() => catalogQ.data?.providers ?? [], [catalogQ.data]);
  const customProviders = useMemo(() => customsQ.data?.providers ?? [], [customsQ.data]);
  const hasLocalBrowserRuns = useMemo(() => runs.some((r) => r.runner_config_version === "browser"), [runs]);

  const latestByKey = useMemo(() => {
    // Preference per provider: a complete current-era (v4) run beats a
    // complete older-era run, which beats a partial run; anything else
    // (control/incomplete/unreliable/legacy) ranks last. Within a rank the
    // newest run wins. This keeps a fresh partial/browser re-run or a stale
    // pre-v4 score from displacing the best comparable complete result,
    // while still surfacing partials when nothing complete exists.
    const rank = (r: Run): number => {
      if (r.score_status === "complete") return r.scoring_version >= SCORING_VERSION ? 3 : 2;
      if (r.score_status === "partial") return 1;
      return 0;
    };
    const m = new Map<string, Run>();
    for (const r of runs) {
      const cur = m.get(r.provider_key);
      if (!cur) {
        m.set(r.provider_key, r);
        continue;
      }
      const rr = rank(r);
      const rc = rank(cur);
      const tr = Date.parse(r.created_at) || 0;
      const tc = Date.parse(cur.created_at) || 0;
      if (rr > rc || (rr === rc && tr > tc)) m.set(r.provider_key, r);
    }
    return m;
  }, [runs]);

  const leaderboard = useMemo(() => {
    const latest = [...latestByKey.values()];
    return latest.sort((a, b) => {
      const sa = a.score ?? -1;
      const sb = b.score ?? -1;
      if (sb !== sa) return sb - sa;
      return (b.security_score ?? 0) - (a.security_score ?? 0);
    });
  }, [latestByKey]);

  const jobByKey = useMemo(() => {
    const m = new Map<string, Job>();
    for (const j of queueJobs) {
      if ((j.status === "queued" || j.status === "running") && !m.has(j.provider_key)) {
        m.set(j.provider_key, j);
      }
    }
    return m;
  }, [queueJobs]);

  const queuePosition = useMemo(() => {
    const m = new Map<number, number>();
    let pos = 0;
    for (const j of queueJobs) {
      if (j.status === "queued" || j.status === "running") {
        pos++;
        m.set(j.id, pos);
      }
    }
    return m;
  }, [queueJobs]);

  const customDomains = useMemo(() => {
    const parts = customText
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.includes("."));
    return [...new Set(parts)].slice(0, 50);
  }, [customText]);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ["runs"] });
    void queryClient.invalidateQueries({ queryKey: ["queue"] });
    void queryClient.invalidateQueries({ queryKey: ["samples"] });
    void queryClient.invalidateQueries({ queryKey: ["customs"] });
  };

  const enqueueMut = useMutation({
    mutationFn: (vars: {
      items: Array<{ providerKey?: string; dohUrl?: string; label?: string }>;
      kind?: "single" | "baseline";
    }) =>
      api.enqueueTests({
        items: vars.items,
        kind: vars.kind ?? "single",
        customDomains: customDomains.length > 0 ? customDomains : undefined,
      }),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["queue"] });
    },
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const rerunFromRun = (run: Run) => {
    if (run.doh_url.startsWith("current-dns://") || run.provider_key === "custom:my-current-dns") {
      setTab("my-dns");
      return;
    }
    if (run.is_custom || run.provider_key.startsWith("custom:")) {
      enqueueMut.mutate({ items: [{ dohUrl: run.doh_url, label: run.label }] });
    } else {
      enqueueMut.mutate({ items: [{ providerKey: run.provider_key }] });
    }
  };

  const cancelJobMut = useMutation({
    mutationFn: (jobId: number) => api.cancelJob({ jobId }),
    onSuccess: (r) => {
      void queryClient.invalidateQueries({ queryKey: ["queue"] });
      if (!r.ok) setActionError(r.message);
    },
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const refreshSamplesMut = useMutation({
    mutationFn: () => api.refreshSamples({}),
    onSuccess: (r) => {
      setActionError(r.note);
      void queryClient.invalidateQueries({ queryKey: ["samples"] });
      if (domainsRequested) void queryClient.invalidateQueries({ queryKey: ["sample-domains"] });
    },
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const validateMut = useMutation({
    mutationFn: (dohUrl: string) => api.validateProvider({ dohUrl }),
    onSuccess: (r) => setCpMessage(r.message),
    onError: (e) => setCpMessage(e instanceof Error ? e.message : String(e)),
  });

  const saveCustomMut = useMutation({
    mutationFn: (vars: { label: string; dohUrl: string }) => api.saveCustomProvider(vars),
    onSuccess: (_data, vars) => {
      setCpMessage("Saved and queued for testing.");
      invalidateAll();
      enqueueMut.mutate({ items: [{ dohUrl: vars.dohUrl, label: vars.label }] });
    },
    onError: (e) => setCpMessage(e instanceof Error ? e.message : String(e)),
  });

  const deleteCustomMut = useMutation({
    mutationFn: (id: number) => api.deleteCustomProvider({ id }),
    onSuccess: invalidateAll,
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const deleteRunMut = useMutation({
    mutationFn: (runId: number) => api.deleteRun({ runId }),
    onSuccess: invalidateAll,
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const handleExport = (format: "json" | "csv") => {
    if (format === "json") {
      downloadFile("dns-runs.json", JSON.stringify(runs, null, 2), "application/json");
    } else {
      downloadFile("dns-runs.csv", buildRunsCsv(runs), "text/csv");
    }
  };

  const enqueueAll = (kind: "single" | "baseline") => {
    const items: Array<{ providerKey?: string; dohUrl?: string; label?: string }> = providers.map((p) => ({
      providerKey: p.key,
    }));
    if (kind === "single") {
      for (const c of customProviders) items.push({ dohUrl: c.doh_url, label: c.label });
    }
    enqueueMut.mutate({ items, kind });
  };

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="header-inner">
          <div className="header-row">
            <div className="brand">
              <h1>DNS Testing Tool</h1>
              <span className="brand-sub">RFC 8484 DoH · Scoring v{SCORING_VERSION}</span>
            </div>
            <div className="header-actions">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={providers.length === 0 || enqueueMut.isPending}
                onClick={() => enqueueAll("single")}
              >
                Run all<span className="hide-xs"> ({providers.length})</span>
              </button>
              <div className="header-secondary-desktop">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={baselineActive || providers.length === 0}
                  onClick={() => enqueueAll("baseline")}
                >
                  {baselineActive ? "Re-baselining…" : "Re-baseline all"}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={runs.length === 0}
                  onClick={() => handleExport("json")}
                >
                  Export JSON
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={runs.length === 0}
                  onClick={() => handleExport("csv")}
                >
                  Export CSV
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={runs.length === 0}
                  title="Download complete data.json snapshot with all saved runs"
                  onClick={() =>
                    downloadFile(
                      "data.json",
                      JSON.stringify(
                        {
                          getCatalog: catalogQ.data ?? { providers },
                          getSampleInfo: samplesQ.data ?? { samples: [], sample_set_id: "", note: null },
                          listRuns: { runs },
                        },
                        null,
                        2,
                      ),
                      "application/json",
                    )
                  }
                >
                  Save snapshot
                </button>
                <label className="btn btn-sm" style={{ cursor: "pointer" }} title="Import saved dns-runs.json or data.json">
                  Import
                  <input
                    type="file"
                    accept="application/json,.json"
                    className="sr-only"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      void file
                        .text()
                        .then((text) => {
                          const added = importRunsLocally(text);
                          setActionError(null);
                          setCpMessage(`Imported ${added} saved run${added === 1 ? "" : "s"}.`);
                          invalidateAll();
                        })
                        .catch((err: unknown) => {
                          setCpMessage(null);
                          setActionError(
                            `Import failed: ${err instanceof Error ? err.message : String(err)}`,
                          );
                        });
                      e.target.value = "";
                    }}
                  />
                </label>
                {tokenSaved && !staticMode && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    title="Remove the saved server access token from this browser"
                    onClick={() => {
                      clearAccessToken();
                      setTokenSaved(false);
                      setCpMessage("Saved access token cleared.");
                    }}
                  >
                    Clear token
                  </button>
                )}
              </div>
              <details className="header-more-mobile">
                <summary className="btn btn-sm" aria-label="More actions">
                  More ▾
                </summary>
                <div className="header-more-menu">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={baselineActive || providers.length === 0}
                    onClick={(e) => {
                      enqueueAll("baseline");
                      e.currentTarget.closest("details")?.removeAttribute("open");
                    }}
                  >
                    {baselineActive ? "Re-baselining…" : "Re-baseline all"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={runs.length === 0}
                    onClick={(e) => {
                      handleExport("json");
                      e.currentTarget.closest("details")?.removeAttribute("open");
                    }}
                  >
                    Export JSON
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={runs.length === 0}
                    onClick={(e) => {
                      handleExport("csv");
                      e.currentTarget.closest("details")?.removeAttribute("open");
                    }}
                  >
                    Export CSV
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={runs.length === 0}
                    onClick={(e) => {
                      downloadFile(
                        "data.json",
                        JSON.stringify(
                          {
                            getCatalog: catalogQ.data ?? { providers },
                            getSampleInfo: samplesQ.data ?? { samples: [], sample_set_id: "", note: null },
                            listRuns: { runs },
                          },
                          null,
                          2,
                        ),
                        "application/json",
                      );
                      e.currentTarget.closest("details")?.removeAttribute("open");
                    }}
                  >
                    Save snapshot
                  </button>
                  <label className="btn btn-sm" style={{ cursor: "pointer" }}>
                    Import JSON
                    <input
                      type="file"
                      accept="application/json,.json"
                      className="sr-only"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (!file) return;
                        void file
                          .text()
                          .then((text) => {
                            const added = importRunsLocally(text);
                            setActionError(null);
                            setCpMessage(`Imported ${added} saved run${added === 1 ? "" : "s"}.`);
                            invalidateAll();
                          })
                          .catch((err: unknown) => {
                            setCpMessage(null);
                            setActionError(
                              `Import failed: ${err instanceof Error ? err.message : String(err)}`,
                            );
                          });
                        e.target.value = "";
                        e.currentTarget.closest("details")?.removeAttribute("open");
                      }}
                    />
                  </label>
                  {tokenSaved && !staticMode && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={(e) => {
                        clearAccessToken();
                        setTokenSaved(false);
                        setCpMessage("Saved access token cleared.");
                        e.currentTarget.closest("details")?.removeAttribute("open");
                      }}
                    >
                      Clear token
                    </button>
                  )}
                </div>
              </details>
              <button
                type="button"
                className="btn btn-sm"
                title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              >
                {theme === "dark" ? "☀" : "☾"}
                <span className="hide-xs"> {theme === "dark" ? "Light" : "Dark"}</span>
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
                setTab(next);
                document.getElementById(`tab-${next}`)?.focus();
              }
            }}
          >
            {(
              [
                { key: "leaderboard", label: "Leaderboard", count: leaderboard.length },
                { key: "compare", label: "Compare" },
                { key: "my-dns", label: "My DNS & Leak Test" },
                { key: "providers", label: "Custom & Batch", count: customProviders.length > 0 ? customProviders.length : undefined },
                { key: "lookup", label: "Lookup & Protocols" },
                { key: "history", label: "History & Trends", count: runs.length },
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
                onClick={() => setTab(item.key)}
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
        {staticMode && (
          <div className="banner banner-amber" role="status">
            <span>
              <strong>Live browser mode:</strong>{" "}
              {samplesQ.data?.sample_set_id ? (
                <>
                  Daily snapshot{" "}
                  <code>
                    {/\d{4}-\d{2}-\d{2}/.exec(samplesQ.data.sample_set_id)?.[0] ?? samplesQ.data.sample_set_id}
                  </code>{" "}
                  loaded.{" "}
                </>
              ) : null}
              28 of 30 resolvers run directly in your browser and auto-save locally (only OpenDNS requires the daily
              GitHub Action or CORS proxy).
              {hasLocalBrowserRuns && (
                <>
                  {" "}
                  <strong>
                    {getLocalRuns().length} local browser run{getLocalRuns().length === 1 ? "" : "s"} active.
                  </strong>
                </>
              )}
            </span>
            {hasLocalBrowserRuns && (
              <button
                type="button"
                className="btn btn-sm"
                title="Clear local browser overrides and show the latest daily GitHub snapshot"
                onClick={() => {
                  clearLocalRuns();
                  invalidateAll();
                }}
              >
                Sync to daily snapshot
              </button>
            )}
          </div>
        )}

        {actionError && (
          <div className="banner banner-red" role="alert">
            <span>{actionError}</span>
            <button type="button" className="btn btn-sm" onClick={() => setActionError(null)}>
              Dismiss
            </button>
          </div>
        )}

        <QueuePanel
          jobs={queueJobs}
          running={queueQ.data?.running ?? 0}
          queued={queueQ.data?.queued ?? 0}
          nowMs={nowMs}
          queuePosition={queuePosition}
          onCancel={(id) => cancelJobMut.mutate(id)}
          onRetryFailed={
            staticMode
              ? () => {
                  retryFailedBrowserJobs();
                  void queryClient.invalidateQueries({ queryKey: ["queue"] });
                }
              : () => {
                  const failed = queueJobs.filter((j) => j.status === "failed");
                  if (failed.length > 0) {
                    enqueueMut.mutate({
                      items: failed.map((j) =>
                        j.provider_key.startsWith("custom:")
                          ? { dohUrl: j.provider_key.slice("custom:".length), label: j.label }
                          : { providerKey: j.provider_key },
                      ),
                    });
                  }
                }
          }
        />

        <div role="tabpanel" id={`tabpanel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0}>
        <Suspense fallback={<div className="empty-box" role="status">Loading…</div>}>
        {tab === "leaderboard" && (
          <LeaderboardView
            leaderboard={leaderboard}
            allRuns={runs}
            providers={providers}
            activeSetId={samplesQ.data?.sample_set_id ?? ""}
            jobByKey={jobByKey}
            queuePosition={queuePosition}
            nowMs={nowMs}
            isLoading={runsQ.isPending}
            search={search}
            groupFilter={groupFilter}
            onSearchChange={setSearch}
            onGroupFilterChange={setGroupFilter}
            onEnqueue={(items) => enqueueMut.mutate({ items })}
            onInspectRun={(runId) => {
              setDetailRunId(runId);
              setTab("history");
            }}
            onRerun={rerunFromRun}
          />
        )}

        {tab === "compare" && (
          <CompareView
            providers={providers}
            latestByKey={latestByKey}
            selectedKeys={compareKeys}
            onSelectKeys={setCompareKeys}
            onRerunProvider={(provider) => enqueueMut.mutate({ items: [{ providerKey: provider.key }] })}
          />
        )}

        {tab === "my-dns" && (
          <MyDnsView
            onSaveAndBenchmarkDoh={(label, dohUrl) => {
              setCpMessage(null);
              saveCustomMut.mutate({ label, dohUrl });
              setTab("providers");
            }}
            onSavedRun={() => {
              invalidateAll();
              setTab("leaderboard");
            }}
          />
        )}

        {tab === "providers" && (
          <ProvidersView
            providers={providers}
            customProviders={customProviders}
            latestByKey={latestByKey}
            jobByKey={jobByKey}
            queuePosition={queuePosition}
            nowMs={nowMs}
            customText={customText}
            customDomainsCount={customDomains.length}
            onCustomTextChange={setCustomText}
            onEnqueue={(items) => enqueueMut.mutate({ items })}
            onValidateCustom={(url) => {
              setCpMessage(null);
              validateMut.mutate(url);
            }}
            onSaveAndTestCustom={(label, dohUrl) => {
              setCpMessage(null);
              saveCustomMut.mutate({ label, dohUrl });
            }}
            onDeleteCustom={(id) => deleteCustomMut.mutate(id)}
            validating={validateMut.isPending}
            savingCustom={saveCustomMut.isPending}
            cpMessage={cpMessage}
          />
        )}

        {tab === "lookup" && <LookupView providers={providers} staticMode={staticMode} />}

        {tab === "history" && (
          <HistoryView
            runs={runs}
            providers={providers}
            jobByKey={jobByKey}
            queuePosition={queuePosition}
            staticMode={staticMode}
            isLoading={runsQ.isPending}
            compareIds={compareIds}
            onToggleCompare={(runId, checked) => {
              setCompareIds((prev) => (checked ? [...prev.slice(-3), runId] : prev.filter((id) => id !== runId)));
            }}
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
            onRerun={rerunFromRun}
          />
        )}

        {tab === "samples" && (
          <SamplesView
            samples={samplesQ.data?.samples ?? []}
            sampleSetId={samplesQ.data?.sample_set_id ?? ""}
            sampleNote={samplesQ.data?.note ?? null}
            staticMode={staticMode}
            refreshing={refreshSamplesMut.isPending}
            onRefresh={() => refreshSamplesMut.mutate()}
            domainsData={sampleDomainsQ.data}
            domainsPending={sampleDomainsQ.isPending}
            domainsError={sampleDomainsQ.error instanceof Error ? sampleDomainsQ.error : null}
            domainsRequested={domainsRequested}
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
