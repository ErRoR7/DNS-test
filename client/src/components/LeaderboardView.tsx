import { useMemo, useState } from "react";
import type { Job, Provider, Run } from "../../../shared/types";
import { fmtTime, GROUPS, pct } from "../format";
import { JobChip, LatencyBandChip, ScoreBadge, StatusBadges, SubPills } from "./RunPrimitives";

interface LeaderboardViewProps {
  leaderboard: Run[];
  providers: Provider[];
  activeSetId: string;
  jobByKey: Map<string, Job>;
  queuePosition: Map<number, number>;
  isLoading: boolean;
  onInspectRun: (runId: number) => void;
  onRerun: (run: Run) => void;
}

export function LeaderboardView({
  leaderboard,
  providers,
  activeSetId,
  jobByKey,
  queuePosition,
  isLoading,
  onInspectRun,
  onRerun,
}: LeaderboardViewProps) {
  const [search, setSearch] = useState("");
  const [groupFilter, setGroupFilter] = useState<string>("all");

  const groupOfRun = (r: Run): string => providers.find((p) => p.key === r.provider_key)?.group ?? "custom";

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return leaderboard.filter((r) => {
      if (groupFilter !== "all" && groupOfRun(r) !== groupFilter) return false;
      if (q && !r.label.toLowerCase().includes(q) && !r.provider_key.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [leaderboard, search, groupFilter, providers]);

  const topPrivacy = useMemo(
    () => leaderboard.find((r) => groupOfRun(r) === "privacy" && r.score !== null),
    [leaderboard, providers],
  );
  const topThreats = useMemo(
    () => leaderboard.find((r) => groupOfRun(r) === "threats" && r.score !== null),
    [leaderboard, providers],
  );
  const latencyRows = useMemo(
    () =>
      filtered
        .filter((r) => r.latency_median_ms !== null && !r.latency_unreliable)
        .sort((a, b) => (a.latency_median_ms ?? 0) - (b.latency_median_ms ?? 0)),
    [filtered],
  );
  const latencyExcluded = useMemo(
    () => filtered.filter((r) => r.latency_median_ms === null || !!r.latency_unreliable),
    [filtered],
  );
  const fastest = latencyRows[0];
  const latencyScale = Math.max(1, ...latencyRows.map((r) => r.latency_p95_ms ?? r.latency_median_ms ?? 0));

  const renderTable = (rows: Run[]) => (
    <div className="table-wrap" style={{ marginTop: 8 }}>
      <table className="data-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Provider</th>
            <th>Score</th>
            <th>Sub-scores</th>
            <th>Blocking (Ads / Trk / Mal)</th>
            <th>Latency</th>
            <th>When</th>
            <th>
              <span className="sr-only">Re-run</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const job = jobByKey.get(r.provider_key);
            const adsP = pct(r.ads_blocked, r.ads_tested);
            const trkP = pct(r.trackers_blocked, r.trackers_tested);
            const malP = pct(r.malware_blocked, r.malware_tested);
            return (
              <tr key={r.id}>
                <td className="mono dim">{r.score !== null ? i + 1 : "—"}</td>
                <td>
                  <div>
                    <button
                      type="button"
                      onClick={() => onInspectRun(r.id)}
                      style={{
                        background: "none",
                        border: "none",
                        padding: 0,
                        fontWeight: 600,
                        textAlign: "left",
                        color: "var(--text)",
                      }}
                      title="Inspect run detail"
                    >
                      {r.label}
                    </button>
                    {job && (
                      <span style={{ marginLeft: 8 }}>
                        <JobChip job={job} position={queuePosition.get(job.id)} />
                      </span>
                    )}
                    {r.runner_config_version === "browser" && (
                      <span className="chip chip-accent" style={{ marginLeft: 6 }}>
                        LIVE BROWSER
                      </span>
                    )}
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <StatusBadges run={r} />
                  </div>
                </td>
                <td>
                  <ScoreBadge run={r} />
                </td>
                <td>
                  <SubPills run={r} />
                </td>
                <td className="mono" style={{ fontSize: 12 }}>
                  <span>{adsP === null ? "—" : `${adsP}%`}</span>
                  <span className="dim"> / </span>
                  <span>{trkP === null ? "—" : `${trkP}%`}</span>
                  <span className="dim"> / </span>
                  <span>{malP === null ? "—" : `${malP}%`}</span>
                </td>
                <td className="mono" style={{ fontSize: 12 }}>
                  {r.latency_median_ms !== null ? (
                    <div>
                      <span>{r.latency_median_ms} ms </span>
                      <LatencyBandChip ms={r.latency_median_ms} />
                      {r.latency_warm_median_ms !== null && (
                        <div className="dim" style={{ fontSize: 11 }}>
                          warm {r.latency_warm_median_ms} ms
                        </div>
                      )}
                      {r.latency_uncached_median_ms !== null && (
                        <div className="dim" style={{ fontSize: 11 }}>
                          uncached {r.latency_uncached_median_ms} ms
                        </div>
                      )}
                      {r.latency_pop && (
                        <div className="dim" style={{ fontSize: 11 }}>
                          from {r.latency_pop}
                        </div>
                      )}
                    </div>
                  ) : (
                    "—"
                  )}
                  {!!r.latency_unreliable && (
                    <div style={{ color: "var(--amber)", fontSize: 11 }}>unreliable</div>
                  )}
                  {activeSetId && r.sample_set_id && r.sample_set_id !== activeSetId && r.sample_set_id !== "browser-live" && (
                    <div style={{ color: "var(--amber)", fontSize: 11 }}>older snapshot</div>
                  )}
                </td>
                <td className="mono dim" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                  {fmtTime(r.created_at)}
                </td>
                <td>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Re-run test for ${r.label}`}
                    disabled={!!job}
                    onClick={() => onRerun(r)}
                  >
                    {job ? (job.status === "running" ? "Running…" : "Queued…") : "Re-run"}
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="stack-lg">
      {/* KPI summary */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Top Privacy Track</div>
          <div className="kpi-value" style={{ color: "var(--accent)" }}>
            {topPrivacy ? `${topPrivacy.score}` : "—"}
          </div>
          <div className="kpi-sub">{topPrivacy ? topPrivacy.label : "No scored runs yet"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Top Threats Track</div>
          <div className="kpi-value" style={{ color: "var(--mint)" }}>
            {topThreats ? `${topThreats.score}` : "—"}
          </div>
          <div className="kpi-sub">{topThreats ? topThreats.label : "No scored runs yet"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Fastest Cached Median</div>
          <div className="kpi-value">{fastest ? `${fastest.latency_median_ms} ms` : "—"}</div>
          <div className="kpi-sub">{fastest ? fastest.label : "No reliable latency yet"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Providers Measured</div>
          <div className="kpi-value">
            {leaderboard.length}
            <span className="dim" style={{ fontSize: 13, fontWeight: 400 }}>
              {" "}
              / {providers.length}
            </span>
          </div>
          <div className="kpi-sub">{activeSetId ? `Snapshot ${activeSetId}` : "Latest run per provider"}</div>
        </div>
      </div>

      {/* Filter bar */}
      <div className="filter-bar">
        <input
          type="search"
          className="input input-search"
          placeholder="Filter providers by name…"
          aria-label="Filter providers"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="pill-group" role="group" aria-label="Filter by group">
          {[
            { key: "all", label: "All groups" },
            { key: "privacy", label: "Privacy & Ads" },
            { key: "threats", label: "Threats Only" },
            { key: "unfiltered", label: "Unfiltered" },
            { key: "custom", label: "Custom" },
          ].map((g) => (
            <button
              key={g.key}
              type="button"
              className={`pill-btn${groupFilter === g.key ? " active" : ""}`}
              onClick={() => setGroupFilter(g.key)}
            >
              {g.label}
            </button>
          ))}
        </div>
      </div>

      {/* Grouped Leaderboard */}
      <section aria-label="Leaderboard" className="stack-md">
        {filtered.length === 0 && (
          <div className="empty-box">{isLoading ? "Loading runs…" : "No matching runs yet."}</div>
        )}

        {GROUPS.map((g) => {
          const rows = filtered.filter((r) => groupOfRun(r) === g.key);
          if (rows.length === 0) return null;
          return (
            <div key={g.key}>
              <h2 className="section-title">
                {g.header}
                <span className="section-sub">{rows.length} resolvers</span>
              </h2>
              {renderTable(rows)}
            </div>
          );
        })}

        {filtered.some((r) => groupOfRun(r) === "custom") && (
          <div>
            <h2 className="section-title">Custom Providers</h2>
            {renderTable(filtered.filter((r) => groupOfRun(r) === "custom"))}
          </div>
        )}

        <p className="mono" style={{ fontSize: 12, color: "var(--amber)", margin: 0 }}>
          Differences under ~5 points are within measurement noise at current sample sizes. Click any provider name to inspect per-domain results, or click Re-run to test live.
        </p>
      </section>

      {/* Latency Comparison */}
      <section aria-label="Latency comparison" className="panel">
        <div className="panel-header">
          <h2>
            Latency comparison
            <span className="section-sub">cached median · solid = median, faint = p95 · informational (0 pts)</span>
          </h2>
        </div>

        {latencyRows.length === 0 ? (
          <p className="dim" style={{ margin: 0 }}>
            No reliable latency measurements yet — run a test to populate the chart.
          </p>
        ) : (
          <div className="stack-sm">
            {latencyRows.map((r) => (
              <div key={r.id}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 10 }}>
                  <span>
                    <strong>{r.label}</strong>
                    {r.latency_warm_median_ms !== null && (
                      <span className="mono dim" style={{ fontSize: 11, marginLeft: 8 }}>
                        warm {r.latency_warm_median_ms} ms
                      </span>
                    )}
                    {r.latency_pop && (
                      <span className="mono dim" style={{ fontSize: 11, marginLeft: 8 }}>
                        from {r.latency_pop}
                      </span>
                    )}
                  </span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {r.latency_median_ms} ms{" "}
                    <span className="dim">p95 {r.latency_p95_ms ?? "—"} ms</span>{" "}
                    <LatencyBandChip ms={r.latency_median_ms} />
                  </span>
                </div>
                <div
                  className="latency-track"
                  role="img"
                  aria-label={`${r.label}: median ${r.latency_median_ms} ms, p95 ${r.latency_p95_ms ?? "n/a"} ms`}
                >
                  <div
                    className="latency-p95"
                    style={{
                      width: `${(((r.latency_p95_ms ?? r.latency_median_ms ?? 0) / latencyScale) * 100).toFixed(1)}%`,
                    }}
                  />
                  <div
                    className="latency-med"
                    style={{
                      width: `${(((r.latency_median_ms ?? 0) / latencyScale) * 100).toFixed(1)}%`,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}

        {latencyExcluded.length > 0 && (
          <p className="mono dim" style={{ fontSize: 11, margin: "12px 0 0" }}>
            Excluded (unreliable or unmeasured): {latencyExcluded.map((r) => r.label).join(" · ")}
          </p>
        )}
      </section>
    </div>
  );
}
