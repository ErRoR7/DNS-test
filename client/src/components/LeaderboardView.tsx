import { useMemo, useRef, type ReactNode } from "react";
import type { Provider, Run } from "../../../shared/types";
import {
  buildRelativeUrl,
  buildShareUrl,
  defaultSortDir,
  type SortDir,
  type SortField,
} from "../deeplink";
import {
  adultCounts,
  correctnessCounts,
  fmtTime,
  leaderboardGroupOf,
  LEADERBOARD_GROUPS,
  pct,
  phishingCounts,
  protocolPoints,
  TRACK_WEIGHTS,
  type GroupTrack,
} from "../format";
import { ResolverModal } from "./ResolverModal";
import {
  CopyLinkButton,
  LatencyBandChip,
  ScoreBadge,
  SectionAnchor,
  StatusBadges,
  SubPills,
} from "./RunPrimitives";

const HAGEZI_ORDER = [
  "hagezi-light",
  "hagezi-normal",
  "hagezi-pro",
  "hagezi-proplus",
  "hagezi-ultimate",
  "hagezi-tif",
] as const;

interface LeaderboardViewProps {
  leaderboard: Run[];
  allRuns: Run[];
  providers: Provider[];
  activeSetId: string;
  isLoading: boolean;
  search: string;
  groupFilter: string;
  sortField: SortField;
  sortDir: SortDir;
  selectedProviderKey: string | null;
  onSearchChange: (q: string) => void;
  onGroupFilterChange: (g: string) => void;
  onSortChange: (field: SortField, dir: SortDir) => void;
  onSelectProviderKey: (key: string | null) => void;
  onInspectRun: (runId: number) => void;
}

export function LeaderboardView({
  leaderboard,
  allRuns,
  providers,
  activeSetId,
  isLoading,
  search,
  groupFilter,
  sortField,
  sortDir,
  selectedProviderKey,
  onSearchChange,
  onGroupFilterChange,
  onSortChange,
  onSelectProviderKey,
  onInspectRun,
}: LeaderboardViewProps) {
  const setSelectedProviderKey = onSelectProviderKey;
  const groupsRef = useRef<HTMLElement | null>(null);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      onSortChange(field, sortDir === "desc" ? "asc" : "desc");
    } else {
      onSortChange(field, defaultSortDir(field));
    }
  };

  const sortIndicator = (field: SortField) =>
    sortField === field ? (sortDir === "desc" ? " ↓" : " ↑") : "";
  const ariaSort = (fields: SortField[]): "ascending" | "descending" | undefined =>
    fields.includes(sortField) ? (sortDir === "desc" ? "descending" : "ascending") : undefined;

  const groupOfRun = (r: Run): string => {
    const provider = providers.find((p) => p.key === r.provider_key);
    return leaderboardGroupOf(provider?.scope ?? r.scope, provider?.group ?? "custom");
  };

  const sortRows = (rows: Run[]): Run[] => {
    const dir = sortDir === "desc" ? -1 : 1;
    return [...rows].sort((a, b) => {
      let va: number;
      let vb: number;
      switch (sortField) {
        case "ads":
          va = pct(a.ads_blocked, a.ads_tested) ?? -1;
          vb = pct(b.ads_blocked, b.ads_tested) ?? -1;
          break;
        case "trackers":
          va = pct(a.trackers_blocked, a.trackers_tested) ?? -1;
          vb = pct(b.trackers_blocked, b.trackers_tested) ?? -1;
          break;
        case "malware":
          va = pct(a.malware_blocked, a.malware_tested) ?? -1;
          vb = pct(b.malware_blocked, b.malware_tested) ?? -1;
          break;
        case "latency":
          va = a.latency_median_ms ?? Number.POSITIVE_INFINITY;
          vb = b.latency_median_ms ?? Number.POSITIVE_INFINITY;
          break;
        case "when":
          va = new Date(a.created_at).getTime();
          vb = new Date(b.created_at).getTime();
          break;
        default:
          va = a.score ?? -1;
          vb = b.score ?? -1;
          break;
      }
      if (va !== vb) return (va - vb) * dir;
      return (b.score ?? -1) - (a.score ?? -1);
    });
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return leaderboard.filter((r) => {
      if (groupFilter !== "all" && groupOfRun(r) !== groupFilter) return false;
      if (q && !r.label.toLowerCase().includes(q) && !r.provider_key.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [leaderboard, search, groupFilter, providers]);

  // Top score per group, preferring current-era (v5) runs: a stale pre-v5
  // score must not headline a group once v5 runs exist, since the formulas
  // (and, for Family/Unfiltered, what is measured at all) changed.
  const topOfGroup = (group: string): Run | undefined => {
    const scored = leaderboard.filter((r) => groupOfRun(r) === group && r.score !== null);
    const current = scored.filter((r) => r.scoring_version >= 5);
    const pool = current.length > 0 ? current : scored;
    return pool.sort((a, b) => (b.score ?? -1) - (a.score ?? -1))[0];
  };
  const topPrivacy = useMemo(() => topOfGroup("privacy"), [leaderboard, providers]);
  const topFamily = useMemo(() => topOfGroup("family"), [leaderboard, providers]);
  const topThreats = useMemo(() => topOfGroup("threats"), [leaderboard, providers]);
  const topUnfiltered = useMemo(() => topOfGroup("unfiltered"), [leaderboard, providers]);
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

  const hageziRuns = useMemo(() => {
    const byKey = new Map(leaderboard.map((r) => [r.provider_key, r]));
    return HAGEZI_ORDER.map((k) => byKey.get(k)).filter((r): r is Run => !!r);
  }, [leaderboard]);

  const thSortStyle = {
    background: "none",
    border: "none",
    padding: 0,
    font: "inherit",
    color: "inherit",
    cursor: "pointer",
    whiteSpace: "nowrap" as const,
  };

  const renderTable = (rows: Run[], groupKey?: string) => {
    // The fourth rate shown is the one that defines the group in v5:
    // Adult for Family, Phishing for Threats, Correctness for Unfiltered.
    const extraRate = (r: Run): { label: string; text: string } | null => {
      if (groupKey === "family") {
        const c = adultCounts(r);
        const p = c ? pct(c.blocked, c.tested) : null;
        return { label: "Adult", text: p === null ? "—" : `${p}%` };
      }
      if (groupKey === "threats") {
        const c = phishingCounts(r);
        const p = c ? pct(c.blocked, c.tested) : null;
        return { label: "Phish", text: p === null ? "—" : `${p}%` };
      }
      if (groupKey === "unfiltered") {
        const c = correctnessCounts(r);
        const p = c ? pct(c.blocked, c.tested) : null;
        const proto = protocolPoints(r);
        return {
          label: "Correct",
          text: `${p === null ? "—" : `${p}%`}${proto !== null ? ` · proto ${proto}/10` : ""}`,
        };
      }
      return null;
    };
    const extraLabel =
      groupKey === "family"
        ? "Adult"
        : groupKey === "threats"
          ? "Phish"
          : groupKey === "unfiltered"
            ? "Correct / Protocol"
            : null;
    const sorted = sortRows(rows);
    return (
      <div className="table-wrap leaderboard-table-wrap" style={{ marginTop: 8 }}>
        <table className="data-table leaderboard-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Provider</th>
              <th aria-sort={ariaSort(["score"])}>
                <button type="button" style={thSortStyle} aria-label="Sort by score" onClick={() => toggleSort("score")}>
                  Score{sortIndicator("score")}
                </button>
              </th>
              <th>Sub-scores</th>
              <th aria-sort={ariaSort(["ads", "trackers", "malware"])}>
                <button type="button" style={thSortStyle} aria-label="Sort by ads blocked" onClick={() => toggleSort("ads")}>
                  Ads{sortIndicator("ads")}
                </button>
                {" / "}
                <button type="button" style={thSortStyle} aria-label="Sort by trackers blocked" onClick={() => toggleSort("trackers")}>
                  Trk{sortIndicator("trackers")}
                </button>
                {" / "}
                <button type="button" style={thSortStyle} aria-label="Sort by malware blocked" onClick={() => toggleSort("malware")}>
                  Mal{sortIndicator("malware")}
                </button>
                {extraLabel && <span className="dim"> / {extraLabel}</span>}
              </th>
              <th aria-sort={ariaSort(["latency"])}>
                <button type="button" style={thSortStyle} aria-label="Sort by latency" onClick={() => toggleSort("latency")}>
                  Latency{sortIndicator("latency")}
                </button>
              </th>
              <th aria-sort={ariaSort(["when"])}>
                <button type="button" style={thSortStyle} aria-label="Sort by run time" onClick={() => toggleSort("when")}>
                  When{sortIndicator("when")}
                </button>
              </th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r, i) => {
              const adsP = pct(r.ads_blocked, r.ads_tested);
              const trkP = pct(r.trackers_blocked, r.trackers_tested);
              const malP = pct(r.malware_blocked, r.malware_tested);
              return (
                <tr
                  key={r.id}
                  className="clickable-row"
                  onClick={(e) => {
                    if ((e.target as HTMLElement).closest("button, a, input, select, textarea")) return;
                    if (window.getSelection()?.toString()) return;
                    setSelectedProviderKey(r.provider_key);
                  }}
                >
                  <td className="mono dim lb-rank" data-label="Rank">
                    {r.score !== null ? sorted.slice(0, i + 1).filter((x) => x.score !== null).length : "—"}
                  </td>
                  <td className="lb-resolver" data-label="Resolver">
                    <div>
                      <button
                        type="button"
                        className="resolver-link"
                        onClick={() => setSelectedProviderKey(r.provider_key)}
                        title="View resolver details, history & trends"
                      >
                        {r.label} <span className="resolver-chevron" aria-hidden="true">›</span>
                      </button>
                      {r.runner_config_version === "browser" && (
                        <span className="chip chip-accent" style={{ marginLeft: 6 }}>
                          LOCAL
                        </span>
                      )}
                    </div>
                    <div style={{ marginTop: 4 }}>
                      <StatusBadges run={r} />
                    </div>
                  </td>
                  <td className="lb-score" data-label="Score">
                    <ScoreBadge run={r} />
                  </td>
                  <td className="lb-subs" data-label="Subscores">
                    <SubPills run={r} />
                  </td>
                  <td
                    className="mono lb-rates"
                    data-label={extraLabel ? `Ads / Trk / Mal / ${extraLabel}` : "Ads / Trk / Mal"}
                    style={{ fontSize: 12 }}
                  >
                    <span>{adsP === null ? "—" : `${adsP}%`}</span>
                    <span className="dim"> / </span>
                    <span>{trkP === null ? "—" : `${trkP}%`}</span>
                    <span className="dim"> / </span>
                    <span>{malP === null ? "—" : `${malP}%`}</span>
                    {(() => {
                      const extra = extraRate(r);
                      return extra ? (
                        <>
                          <span className="dim"> / </span>
                          <span title={`${extra.label}: ${extra.text}`}>{extra.text}</span>
                        </>
                      ) : null;
                    })()}
                  </td>
                  <td className="mono lb-latency" data-label="Latency" style={{ fontSize: 12 }}>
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
                    {activeSetId &&
                      r.sample_set_id &&
                      r.sample_set_id !== activeSetId &&
                      !r.sample_set_id.startsWith("browser-live") && (
                        <div style={{ color: "var(--amber)", fontSize: 11 }}>older snapshot</div>
                      )}
                  </td>
                  <td className="mono dim lb-when" data-label="When" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                    {fmtTime(r.created_at)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  };

  const showAllProviders = () => {
    onSearchChange("");
    onGroupFilterChange("all");
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // Let the filter state settle before scrolling to the (re-rendered) groups.
    requestAnimationFrame(() =>
      groupsRef.current?.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" }),
    );
  };

  const kpiTile = (opts: {
    label: string;
    value: ReactNode;
    sub: string;
    valueColor?: string;
    ariaLabel: string;
    onClick?: () => void;
  }) => (
    <button
      type="button"
      className="kpi-card kpi-tile"
      onClick={opts.onClick}
      disabled={!opts.onClick}
      aria-label={opts.ariaLabel}
      title={opts.onClick ? opts.ariaLabel : undefined}
    >
      <span className="kpi-label">
        {opts.label}
        {opts.onClick && (
          <span className="kpi-chevron" aria-hidden="true">
            ›
          </span>
        )}
      </span>
      <span className="kpi-value" style={opts.valueColor ? { color: opts.valueColor } : undefined}>
        {opts.value}
      </span>
      <span className="kpi-sub">{opts.sub}</span>
    </button>
  );

  const topTile = (label: string, run: Run | undefined, emptySub: string, valueColor: string) =>
    kpiTile({
      label,
      value: run ? `${run.score}` : "—",
      sub: run ? run.label : emptySub,
      valueColor,
      ariaLabel: run
        ? `${label}: ${run.label}, score ${run.score}. View resolver details, history and trends`
        : `${label}: no scored runs yet`,
      onClick: run ? () => setSelectedProviderKey(run.provider_key) : undefined,
    });

  return (
    <div className="stack-lg">
      {/* KPI summary */}
      <div className="kpi-grid">
        {topTile("Top Privacy Track", topPrivacy, "No scored runs yet", "var(--accent)")}
        {topTile("Top Family Track", topFamily, "No scored runs yet", "var(--accent)")}
        {topTile("Top Threats Track", topThreats, "No scored runs yet", "var(--mint)")}
        {topTile("Top Unfiltered Track", topUnfiltered, "No scored runs yet (scored from v5)", "var(--mint)")}
        {kpiTile({
          label: "Fastest Cached Median",
          value: fastest ? `${fastest.latency_median_ms} ms` : "—",
          sub: fastest ? fastest.label : "No reliable latency yet",
          ariaLabel: fastest
            ? `Fastest cached median: ${fastest.label}, ${fastest.latency_median_ms} milliseconds. View resolver details, history and trends`
            : "Fastest cached median: no reliable latency yet",
          onClick: fastest ? () => setSelectedProviderKey(fastest.provider_key) : undefined,
        })}
        {(() => {
          const catalogKeys = new Set(providers.map((p) => p.key));
          const measuredCatalog = leaderboard.filter((r) => catalogKeys.has(r.provider_key)).length;
          return kpiTile({
            label: "Providers Measured",
            value: (
              <>
                {measuredCatalog}
                <span className="dim" style={{ fontSize: 13, fontWeight: 400 }}>
                  {" "}
                  / {providers.length}
                </span>
              </>
            ),
            sub: activeSetId ? `Snapshot ${activeSetId}` : "Latest run per provider",
            ariaLabel: `Providers measured: ${measuredCatalog} of ${providers.length}. Show all providers in the leaderboard`,
            onClick: showAllProviders,
          });
        })()}
      </div>

      {/* HaGeZi Tier Escalation Matrix */}
      {hageziRuns.length >= 2 && (
        <section id="hagezi" aria-label="HaGeZi tier escalation" className="panel deeplink-target">
          <div className="panel-header">
            <h2>
              HaGeZi tier escalation
              <SectionAnchor href={buildRelativeUrl({ tab: "leaderboard" }, "hagezi")} label="HaGeZi tier escalation" />
              <span className="section-sub">
                Light → Normal → Pro → Pro++ → Ultimate (privacy track) · plus TIF (threats track — its score
                is not comparable to the privacy-track tiers)
              </span>
            </h2>
          </div>
          <div className="table-wrap">
            <table className="data-table" style={{ minWidth: 740 }}>
              <thead>
                <tr>
                  <th style={{ whiteSpace: "nowrap" }}>Tier</th>
                  <th style={{ minWidth: 165, whiteSpace: "nowrap" }}>Score</th>
                  <th>Ads</th>
                  <th>Trackers</th>
                  <th>Malware</th>
                  <th>Overblocked (T1 / T2)</th>
                  <th style={{ whiteSpace: "nowrap" }}>Latency</th>
                </tr>
              </thead>
              <tbody className="mono" style={{ fontSize: 12 }}>
                {hageziRuns.map((r, idx) => {
                  const prev = idx > 0 && r.provider_key !== "hagezi-tif" ? hageziRuns[idx - 1] : undefined;
                  const adsP = pct(r.ads_blocked, r.ads_tested);
                  const trkP = pct(r.trackers_blocked, r.trackers_tested);
                  const malP = pct(r.malware_blocked, r.malware_tested);
                  const prevAds = prev ? pct(prev.ads_blocked, prev.ads_tested) : null;
                  const prevTrk = prev ? pct(prev.trackers_blocked, prev.trackers_tested) : null;
                  const prevMal = prev ? pct(prev.malware_blocked, prev.malware_tested) : null;
                  const delta = (cur: number | null, p: number | null) => {
                    if (cur === null || p === null) return null;
                    const d = Math.round((cur - p) * 10) / 10;
                    if (d === 0) return null;
                    return (
                      <span style={{ color: d > 0 ? "var(--accent)" : "var(--coral)", fontSize: 10, marginLeft: 4 }}>
                        {d > 0 ? `+${d}` : d}
                      </span>
                    );
                  };
                  return (
                    <tr
                      key={r.provider_key}
                      className="clickable-row"
                      onClick={(e) => {
                        if ((e.target as HTMLElement).closest("button, a, input, select, textarea")) return;
                        if (window.getSelection()?.toString()) return;
                        setSelectedProviderKey(r.provider_key);
                      }}
                    >
                      <td style={{ fontFamily: "var(--font-sans)", fontWeight: 600 }}>
                        <button
                          type="button"
                          className="resolver-link"
                          onClick={() => setSelectedProviderKey(r.provider_key)}
                          title="View resolver details, history & trends"
                        >
                          {r.label} <span className="resolver-chevron" aria-hidden="true">›</span>
                        </button>
                      </td>
                      <td>
                        <ScoreBadge run={r} />
                      </td>
                      <td>
                        {adsP === null ? "—" : `${adsP}%`}
                        {delta(adsP, prevAds)}
                      </td>
                      <td>
                        {trkP === null ? "—" : `${trkP}%`}
                        {delta(trkP, prevTrk)}
                      </td>
                      <td>
                        {malP === null ? "—" : `${malP}%`}
                        {delta(malP, prevMal)}
                      </td>
                      <td>
                        <span style={{ color: r.tier1_blocked > 0 ? "var(--red)" : "var(--dim)" }}>
                          T1 {r.tier1_blocked}/{r.tier1_tested}
                        </span>
                        {" · "}
                        <span style={{ color: r.tier2_blocked > 0 ? "var(--amber)" : "var(--dim)" }}>
                          T2 {r.tier2_blocked}/{r.tier2_tested}
                        </span>
                      </td>
                      <td>{r.latency_median_ms !== null ? `${r.latency_median_ms} ms` : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Filter bar */}
      <div className="filter-bar">
        <input
          type="search"
          className="input input-search"
          placeholder="Filter providers by name…"
          aria-label="Filter providers"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <div className="pill-group" role="group" aria-label="Filter by group">
          {[
            { key: "all", label: "All groups" },
            { key: "privacy", label: "Privacy & Ads" },
            { key: "family", label: "Family" },
            { key: "threats", label: "Threats Only" },
            { key: "unfiltered", label: "Unfiltered" },
            ...(leaderboard.some((r) => r.is_custom) || groupFilter === "custom"
              ? [{ key: "custom", label: "Custom" }]
              : []),
          ].map((g) => (
            <button
              key={g.key}
              type="button"
              aria-pressed={groupFilter === g.key}
              className={`pill-btn${groupFilter === g.key ? " active" : ""}`}
              onClick={() => onGroupFilterChange(g.key)}
            >
              {g.label}
            </button>
          ))}
        </div>
        <CopyLinkButton
          getUrl={() =>
            buildShareUrl({
              tab: "leaderboard",
              search,
              groupFilter,
              sortField,
              sortDir,
            })
          }
          ariaLabel="Copy shareable link to this leaderboard view"
        />
      </div>

      {/* Grouped Leaderboard */}
      <section aria-label="Leaderboard" className="stack-md lb-groups" ref={groupsRef}>
        {filtered.length === 0 && (
          <div className="empty-box">{isLoading ? "Loading runs…" : "No matching runs yet."}</div>
        )}

        {LEADERBOARD_GROUPS.map((g) => {
          const rows = filtered.filter((r) => groupOfRun(r) === g.key);
          if (rows.length === 0) return null;
          return (
            <div key={g.key} id={g.key} className="deeplink-target">
              <div className="lb-group-head">
                <h2 className="section-title">
                  {g.header}
                  <SectionAnchor
                    href={buildRelativeUrl({ tab: "leaderboard", search, groupFilter, sortField, sortDir }, g.key)}
                    label={g.header}
                  />
                  <span className="section-sub">
                    {rows.length} resolvers<span className="hide-mobile"> · click column headers to sort</span>
                  </span>
                </h2>
                <p className="dim" style={{ fontSize: 12, margin: "2px 0 0" }}>
                  v5 {g.key} track:{" "}
                  {TRACK_WEIGHTS[g.key as GroupTrack].map((w) => `${w.label} ${w.points}`).join(" · ")}.
                  Scores rank within this group only — they are not comparable across groups.
                </p>
              </div>
              {renderTable(rows, g.key)}
            </div>
          );
        })}

        {(() => {
          const q = search.trim().toLowerCase();
          const measuredKeys = new Set(leaderboard.map((r) => r.provider_key));
          const untested = providers.filter(
            (p) =>
              !measuredKeys.has(p.key) &&
              (groupFilter === "all" || leaderboardGroupOf(p.scope, p.group) === groupFilter) &&
              (!q || p.label.toLowerCase().includes(q) || p.key.toLowerCase().includes(q)),
          );
          if (untested.length === 0) return null;
          return (
            <section id="untested" aria-label="Untested resolvers" className="panel deeplink-target">
              <div className="panel-header">
                <h2>
                  Untested resolvers
                  <SectionAnchor href={buildRelativeUrl({ tab: "leaderboard" }, "untested")} label="Untested resolvers" />
                  <span className="section-sub">{untested.length} catalog endpoints with no run yet</span>
                </h2>
              </div>
              <div className="stack-sm">
                {untested.map((p) => {
                  return (
                    <div key={p.key} className="untested-row">
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600, fontSize: 13 }}>{p.label}</div>
                        <div className="mono dim" style={{ fontSize: 11, overflowWrap: "anywhere" }}>
                          {p.dohUrl}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          );
        })()}

        {filtered.some((r) => groupOfRun(r) === "custom") && (
          <div>
            <h2 className="section-title">Custom Providers</h2>
            {renderTable(filtered.filter((r) => groupOfRun(r) === "custom"), "custom")}
          </div>
        )}

        {filtered.some((r) => r.scope === "Family" && r.scoring_version < 5) && (
          <p className="dim" style={{ fontSize: 12, margin: 0 }}>
            Family runs scored before v5 used the privacy-track formula — their bands do not measure
            family-filtering quality. From v5, Family resolvers are scored on the family track with
            adult-content blocking measured (25 of 100 points).
          </p>
        )}
        <p className="dim" style={{ fontSize: 12, margin: 0 }}>
          Each group is scored on its own v5 track with its own weights (see group headers and Methodology):
          a Privacy 80, a Family 80, a Threats 80 and an Unfiltered 80 measure different things and must not
          be compared across groups. Unfiltered resolvers are scored from v5 (latency, reliability, DNSSEC,
          correctness, protocol support); before v5 they were unscored controls.
        </p>
        <p className="mono" style={{ fontSize: 12, color: "var(--amber)", margin: 0 }}>
          Differences under ~7 points are within measurement noise (daily resampling swings scores by about ±7) at current sample sizes. Click any row for
          details and history &amp; trends. Catalog tests run only via the daily GitHub snapshot.
        </p>
      </section>

      {/* Latency Comparison */}
      <section id="latency" aria-label="Latency comparison" className="panel deeplink-target">
        <div className="panel-header">
          <h2>
            Latency comparison
            <SectionAnchor href={buildRelativeUrl({ tab: "leaderboard", search, groupFilter }, "latency")} label="Latency comparison" />
            <span className="section-sub">
              cached median · solid = median, faint = p95 · scored on the unfiltered track (30 pts),
              informational for the blocking tracks · measured from the GitHub Actions runner, so treat
              absolute values as vantage-specific
            </span>
          </h2>
        </div>

        {latencyRows.length === 0 ? (
          <p className="dim" style={{ margin: 0 }}>
            No reliable latency measurements yet — the daily GitHub snapshot populates this chart.
          </p>
        ) : (
          <div className="stack-sm">
            {latencyRows.map((r) => (
              <div
                key={r.id}
                className="clickable-latency-row"
                onClick={(e) => {
                  if ((e.target as HTMLElement).closest("button, a")) return;
                  if (window.getSelection()?.toString()) return;
                  setSelectedProviderKey(r.provider_key);
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 10 }}>
                  <span>
                    <button
                      type="button"
                      className="resolver-link"
                      onClick={() => setSelectedProviderKey(r.provider_key)}
                      title="View resolver details, history & trends"
                    >
                      {r.label} <span className="resolver-chevron" aria-hidden="true">›</span>
                    </button>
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

      {selectedProviderKey && (() => {
        const resolverRuns = allRuns.filter((r) => r.provider_key === selectedProviderKey);
        const latestRun =
          leaderboard.find((r) => r.provider_key === selectedProviderKey) ??
          [...resolverRuns].sort(
            (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
          )[0];
        if (!latestRun) return null;
        return (
          <ResolverModal
            providerKey={selectedProviderKey}
            provider={providers.find((p) => p.key === selectedProviderKey)}
            latestRun={latestRun}
            runs={resolverRuns}
            activeSetId={activeSetId}
            onClose={() => setSelectedProviderKey(null)}
            onInspectRun={(runId) => {
              setSelectedProviderKey(null);
              onInspectRun(runId);
            }}
          />
        );
      })()}
    </div>
  );
}
