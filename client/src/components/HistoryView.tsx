import { Fragment, useMemo, useState } from "react";
import type { DiffCategory, Provider, Run, RunDetail } from "../../../shared/types";
import { buildRelativeUrl, buildShareUrl } from "../deeplink";
import {
  adultCounts,
  CATEGORIES,
  categoryLabel,
  catScore,
  correctnessCounts,
  DETAIL_LABELS,
  dnssecLabel,
  fmtTime,
  GROUP_ORDER,
  groupHeader,
  groupTrackFor,
  latencyBand,
  leaderboardGroupOf,
  pct,
  phishingCounts,
  protocolPoints,
  rcodeName,
  runBandLabel,
  scoreLabel,
  scoringEra,
  sourceLabel,
  subscoreMaxima,
  trackLabel,
  wilson,
} from "../format";
import { CopyLinkButton, LatencyBandChip, ScoreBadge, SectionAnchor, StatusBadges } from "./RunPrimitives";
import { TrendsChart } from "./TrendsChart";

const BATCH_GAP_MS = 60 * 60 * 1000;

/**
 * Per-domain detail categories. v5 adds adult / phishing / correctness
 * sections; they are read defensively (absent on pre-v5 runs, and possibly
 * absent from the shared RunDetail type until the backend slice lands), so
 * sections render only when the run actually carries them.
 */
type DetailEntryLike = { domain: string; status: string; source?: string; rcode?: number; canaryRcode?: number | null };

function detailEntries(detail: RunDetail, cat: string): DetailEntryLike[] {
  const rec = detail as unknown as Record<string, DetailEntryLike[] | undefined>;
  return rec[cat] ?? [];
}

function detailLabelFor(cat: string, run: Run | undefined): string {
  if (cat === "malware" && run && run.scoring_version < 5) return "Malware / phishing (combined)";
  return DETAIL_LABELS[cat] ?? cat;
}

/** Correctness probes pass/fail rather than block/allow. */
function isCorrectnessPass(status: string): boolean {
  return status === "nxdomain" || status === "passed" || status === "correct";
}

interface RunBatch {
  id: string;
  oldestAt: string;
  newestAt: string;
  isBaseline: boolean;
  runs: Run[];
  eras: string[];
  sampleSetIds: string[];
  hasBrowser: boolean;
}

function fmtBatchRange(oldestIso: string, newestIso: string): string {
  const oldest = new Date(oldestIso);
  const newest = new Date(newestIso);
  if (Number.isNaN(oldest.getTime()) || Number.isNaN(newest.getTime())) {
    return oldestIso === newestIso ? newestIso : `${oldestIso} – ${newestIso}`;
  }
  const dateFmt: Intl.DateTimeFormatOptions = { month: "short", day: "numeric", year: "numeric" };
  const timeFmt: Intl.DateTimeFormatOptions = { hour: "numeric", minute: "2-digit" };
  const oldDate = oldest.toLocaleDateString(undefined, dateFmt);
  const newDate = newest.toLocaleDateString(undefined, dateFmt);
  const oldTime = oldest.toLocaleTimeString(undefined, timeFmt);
  const newTime = newest.toLocaleTimeString(undefined, timeFmt);
  if (Math.abs(newest.getTime() - oldest.getTime()) < 60_000) {
    return `${newDate} · ${newTime}`;
  }
  if (oldDate === newDate) {
    return `${newDate} · ${oldTime} – ${newTime}`;
  }
  return `${oldDate} ${oldTime} – ${newDate} ${newTime}`;
}

function buildRunBatches(runs: Run[]): RunBatch[] {
  const sorted = [...runs].sort((a, b) => {
    const dt = Date.parse(b.created_at) - Date.parse(a.created_at);
    return Number.isNaN(dt) || dt === 0 ? b.id - a.id : dt;
  });

  const raw: Array<{ runs: Run[]; prevT: number; isBaseline: boolean }> = [];
  for (const r of sorted) {
    const parsed = Date.parse(r.created_at);
    const t = Number.isNaN(parsed) ? 0 : parsed;
    const last = raw[raw.length - 1];
    if (
      last &&
      last.isBaseline === r.is_baseline &&
      !Number.isNaN(parsed) &&
      last.prevT - t <= BATCH_GAP_MS
    ) {
      last.runs.push(r);
      last.prevT = t;
    } else {
      raw.push({ runs: [r], prevT: t, isBaseline: r.is_baseline });
    }
  }

  return raw.map((cluster) => {
    const newest = cluster.runs[0]!;
    const oldest = cluster.runs[cluster.runs.length - 1]!;
    return {
      id: `${oldest.id}-${cluster.isBaseline ? "baseline" : "run"}`,
      oldestAt: oldest.created_at,
      newestAt: newest.created_at,
      isBaseline: cluster.isBaseline,
      runs: cluster.runs,
      eras: [...new Set(cluster.runs.map(scoringEra))],
      sampleSetIds: [...new Set(cluster.runs.map((r) => r.sample_set_id).filter(Boolean))],
      hasBrowser: cluster.runs.some((r) => r.runner_config_version === "browser"),
    };
  });
}

interface HistoryViewProps {
  runs: Run[];
  providers: Provider[];
  staticMode: boolean;
  isLoading: boolean;
  compareIds: number[];
  onToggleCompare: (runId: number, checked: boolean) => void;
  trendKey: string;
  onTrendKeyChange: (key: string) => void;
  selectedBatchId: string | null;
  onSelectBatchId: (batchId: string | null) => void;
  diffPair: [number, number] | null;
  onSetDiffPair: (pair: [number, number] | null) => void;
  diffData?: { sample_mismatch: boolean; sample_a: string; sample_b: string; categories: DiffCategory[] };
  diffPending: boolean;
  diffError: Error | null;
  detailRunId: number | null;
  onSetDetailRunId: (runId: number | null) => void;
  detailData?: { detail: RunDetail | null };
  detailPending: boolean;
  detailError: Error | null;
  onDeleteRun: (runId: number) => void;
}

export function HistoryView({
  runs,
  providers,
  staticMode,
  isLoading,
  compareIds,
  onToggleCompare,
  trendKey,
  onTrendKeyChange,
  selectedBatchId,
  onSelectBatchId,
  diffPair,
  onSetDiffPair,
  diffData,
  diffPending,
  diffError,
  detailRunId,
  onSetDetailRunId,
  detailData,
  detailPending,
  detailError,
  onDeleteRun,
}: HistoryViewProps) {
  const [expandedBatches, setExpandedBatches] = useState<Record<string, boolean>>({});
  const groupOfRun = (r: Run): string => {
    const provider = providers.find((p) => p.key === r.provider_key);
    return leaderboardGroupOf(provider?.scope ?? r.scope, provider?.group ?? r.group_name ?? "custom");
  };

  const compareRuns = useMemo(
    () =>
      compareIds
        .map((id) => runs.find((r) => r.id === id))
        .filter((r): r is Run => !!r)
        .sort((a, b) => (GROUP_ORDER[groupOfRun(a)] ?? 4) - (GROUP_ORDER[groupOfRun(b)] ?? 4)),
    [compareIds, runs, providers],
  );
  const compareSampleMismatch =
    compareRuns.length > 1 && new Set(compareRuns.map((r) => r.sample_set_id)).size > 1;

  const batches = useMemo(() => buildRunBatches(runs), [runs]);
  const isBatchOpen = (batchId: string, idx: number) =>
    expandedBatches[batchId] ?? (selectedBatchId === batchId || idx === 0);
  const allExpanded = batches.length > 0 && batches.every((b, idx) => isBatchOpen(b.id, idx));

  const groupRows = (rows: Run[]) => {
    const byGroup = new Map<string, Run[]>();
    for (const r of rows) {
      const g = groupOfRun(r);
      const arr = byGroup.get(g);
      if (arr) arr.push(r);
      else byGroup.set(g, [r]);
    }
    return [...byGroup.entries()]
      .sort((a, b) => (GROUP_ORDER[a[0]] ?? 4) - (GROUP_ORDER[b[0]] ?? 4))
      .map(([key, items]) => ({ key, header: groupHeader(key), rows: items }));
  };

  return (
    <div className="stack-lg">
      <TrendsChart runs={runs} selectedKey={trendKey} onSelectKey={onTrendKeyChange} />

      {/* Side-by-side comparison */}
      {compareRuns.length > 1 && (
        <section id="compare-runs" aria-label="Comparison" className="panel deeplink-target">
          <div className="panel-header">
            <h2>
              Side-by-side comparison ({compareRuns.length} runs)
              <SectionAnchor
                href={buildRelativeUrl({ tab: "history", compareIds }, "compare-runs")}
                label="Side-by-side run comparison"
              />
            </h2>
            <div className="panel-header-actions">
              {compareRuns.length === 2 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onSetDiffPair([compareRuns[0]!.id, compareRuns[1]!.id])}
                >
                  Per-domain diff (A vs B)
                </button>
              )}
              <CopyLinkButton
                getUrl={() => buildShareUrl({ tab: "history", compareIds }, "compare-runs")}
                ariaLabel="Copy shareable link to this run comparison"
              />
            </div>
          </div>
{new Set(compareRuns.map(scoringEra)).size > 1 && (
            <div className="banner banner-amber" role="alert">
              These runs were scored under different formula eras ({compareRuns.map(scoringEra).join(" vs ")}).
              Composite scores are not directly comparable across an era break.
            </div>
          )}
          {new Set(compareRuns.map((r) => groupTrackFor(r.scope, r.group_name))).size > 1 && (
            <div className="banner banner-amber" role="alert">
              These runs are on different scoring tracks (
              {compareRuns.map((r) => `${trackLabel(groupTrackFor(r.scope, r.group_name))} track`).join(" vs ")}).
              From v5 each group has its own weights, so composite scores are not comparable across tracks.
            </div>
          )}
          {compareSampleMismatch && (
            <div className="banner banner-amber" role="alert">
              These runs used different sample sets ({compareRuns.map((r) => r.sample_set_id || "—").join(" vs ")}).
              Compare runs from a shared daily snapshot for an exact like-for-like comparison.
            </div>
          )}
          <div className="table-wrap">
            <table className="data-table" style={{ minWidth: 540 }}>
              <thead>
                <tr>
                  <th>Measure</th>
                  {compareRuns.map((r) => (
                    <th key={r.id}>
                      <div>{r.label}</div>
                      <div className="mono" style={{ fontSize: 10, color: "var(--amber)" }}>
                        {groupHeader(groupOfRun(r))}
                      </div>
                      <div className="mono dim" style={{ fontSize: 11 }}>
                        {fmtTime(r.created_at)}
                      </div>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="mono" style={{ fontSize: 12 }}>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Composite score</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>{r.score !== null ? `${r.score} (${runBandLabel(r) ?? ""})` : scoreLabel(r)}</td>
                  ))}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Latency — cached median</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>
                      {r.latency_median_ms !== null
                        ? `${r.latency_median_ms} ms (${latencyBand(r.latency_median_ms)?.label ?? ""})`
                        : "—"}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Latency — warm repeat</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>{r.latency_warm_median_ms !== null ? `${r.latency_warm_median_ms} ms` : "—"}</td>
                  ))}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Latency — connect / uncached</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>
                      {r.latency_connect_ms !== null ? `${r.latency_connect_ms} ms` : "—"} /{" "}
                      {r.latency_uncached_median_ms !== null ? `${r.latency_uncached_median_ms} ms` : "—"}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Answered from (NSID)</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>{r.latency_pop ?? "—"}</td>
                  ))}
                </tr>
                {CATEGORIES.map((c) => (
                  <tr key={c.key}>
                    <td style={{ fontFamily: "var(--font-sans)" }}>
                      {c.key === "malware" && compareRuns.some((r) => r.scoring_version < 5)
                        ? "Malware (pre-v5 incl. phishing)"
                        : categoryLabel(c.key, compareRuns[0])}
                    </td>
                    {compareRuns.map((r) => {
                      const s = catScore(r, c.key);
                      const p = pct(s.blocked, s.tested);
                      return <td key={r.id}>{p === null ? "—" : `${p}% (${s.blocked}/${s.tested})`}</td>;
                    })}
                  </tr>
                ))}
                {(
                  [
                    { label: "Adult content", get: adultCounts, preV5: "not scored (pre-v5)" },
                    { label: "Phishing", get: phishingCounts, preV5: "in malware (pre-v5)" },
                    { label: "Correctness passed", get: correctnessCounts, preV5: "—" },
                  ] as const
                ).map((row) => (
                  <tr key={row.label}>
                    <td style={{ fontFamily: "var(--font-sans)" }}>{row.label}</td>
                    {compareRuns.map((r) => {
                      const counts = row.get(r);
                      const p = counts ? pct(counts.blocked, counts.tested) : null;
                      return (
                        <td key={r.id}>
                          {counts && p !== null
                            ? `${p}% (${counts.blocked}/${counts.tested})`
                            : r.scoring_version < 5
                              ? row.preV5
                              : "—"}
                        </td>
                      );
                    })}
                  </tr>
                ))}
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Protocol support</td>
                  {compareRuns.map((r) => {
                    const proto = protocolPoints(r);
                    return <td key={r.id}>{proto !== null ? `${proto}/10 (DoH + DoT)` : "—"}</td>;
                  })}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Sub-scores (Sec / Priv / Perf)</td>
                  {compareRuns.map((r) => {
                    const max = subscoreMaxima(r);
                    const part = (v: number | null, m: number | null) => (m === null ? "n/a" : `${v ?? "—"}/${m}`);
                    return (
                      <td key={r.id}>
                        {part(r.security_score, max.security)} / {part(r.privacy_score, max.privacy)} /{" "}
                        {part(r.performance_score, max.performance)}
                      </td>
                    );
                  })}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>Overblocked (T1 / T2)</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>
                      {r.tier1_blocked}/{r.tier1_tested} · {r.tier2_blocked}/{r.tier2_tested}
                    </td>
                  ))}
                </tr>
                <tr>
                  <td style={{ fontFamily: "var(--font-sans)" }}>DNSSEC</td>
                  {compareRuns.map((r) => (
                    <td key={r.id}>{dnssecLabel(r)}</td>
                  ))}
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Per-domain diff */}
      {diffPair !== null && (
        <section id="diff" aria-label="Per-domain diff" className="panel deeplink-target">
          <div className="panel-header">
            <h2>
              Per-domain diff
              <SectionAnchor
                href={buildRelativeUrl({ tab: "history", diffPair }, "diff")}
                label="Per-domain diff"
              />
            </h2>
            <div className="panel-header-actions">
              <CopyLinkButton
                getUrl={() => buildShareUrl({ tab: "history", diffPair }, "diff")}
                ariaLabel="Copy shareable link to this per-domain diff"
              />
              <button type="button" className="btn btn-sm" onClick={() => onSetDiffPair(null)}>
                Close
              </button>
            </div>
          </div>
          {diffPending && <p className="dim">Loading diff…</p>}
          {diffError && (
            <div className="banner banner-red" role="alert">
              {diffError.message}
            </div>
          )}
          {diffData?.sample_mismatch && (
            <div className="banner banner-amber" role="alert">
              Different sample sets ({diffData.sample_a} vs {diffData.sample_b}) — domains only in one snapshot appear as
              one-sided blocks.
            </div>
          )}
          {diffData && (
            <div className="detail-grid">
              {diffData.categories
                .filter((c) => c.only_a.length > 0 || c.only_b.length > 0)
                .map((c) => (
                  <div key={c.category}>
                    <div className="mono dim" style={{ fontSize: 11, textTransform: "uppercase" }}>
                      {DETAIL_LABELS[c.category] ?? c.category} · both{" "}
                      {c.category === "correctness" ? "passed" : "blocked"} {c.both_blocked} · both{" "}
                      {c.category === "correctness" ? "failed" : "allowed"}{" "}
                      {c.both_allowed}
                    </div>
                    {c.only_a.length > 0 && (
                      <div style={{ marginTop: 6 }}>
                        <div className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
                          {c.category === "correctness" ? "Passed" : "Blocked"} by A only ({c.only_a.length})
                        </div>
                        <ul className="detail-list">
                          {c.only_a.map((d) => (
                            <li key={d}>{d}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {c.only_b.length > 0 && (
                      <div style={{ marginTop: 6 }}>
                        <div className="mono" style={{ fontSize: 11, color: "var(--amber)" }}>
                          {c.category === "correctness" ? "Passed" : "Blocked"} by B only ({c.only_b.length})
                        </div>
                        <ul className="detail-list">
                          {c.only_b.map((d) => (
                            <li key={d}>{d}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                ))}
              {diffData.categories.every((c) => c.only_a.length === 0 && c.only_b.length === 0) && (
                <p className="dim">No per-domain differences (or no per-domain detail stored for these runs).</p>
              )}
            </div>
          )}
        </section>
      )}

      {/* Per-run domain detail */}
      {detailRunId !== null && (
        <section id="detail" aria-label="Domain detail" className="panel deeplink-target">
          <div className="panel-header">
            <h2>
              Domain detail — {runs.find((r) => r.id === detailRunId)?.label ?? `#${detailRunId}`}
              <SectionAnchor
                href={buildRelativeUrl({ tab: "history", detailRunId }, "detail")}
                label="Domain detail"
              />
            </h2>
            <div className="panel-header-actions">
              <CopyLinkButton
                getUrl={() => buildShareUrl({ tab: "history", detailRunId }, "detail")}
                ariaLabel="Copy shareable link to this run detail"
              />
              <button type="button" className="btn btn-sm" onClick={() => onSetDetailRunId(null)}>
                Close
              </button>
            </div>
          </div>
          {detailPending && <p className="dim">Loading per-domain records…</p>}
          {detailError && (
            <div className="banner banner-red" role="alert">
              {detailError.message}
            </div>
          )}
          {detailData && detailData.detail === null && (
            <p className="dim">
              No per-domain detail stored for this run (daily snapshots and baseline runs store summary metrics only).
            </p>
          )}
          {detailData?.detail && (
            <>
              <div className="chip-row" style={{ gap: 8 }}>
                {Object.keys(detailData.detail).map((cat) => {
                  const entries = detailEntries(detailData.detail!, cat);
                  if (entries.length === 0 || cat === "dnssec" || cat === "aaaa") return null;
                  const tested = entries.filter((e) => e.status !== "error").length;
                  const hits = entries.filter((e) =>
                    cat === "correctness" ? isCorrectnessPass(e.status) : e.status === "blocked",
                  ).length;
                  const p = pct(hits, tested);
                  const ci = wilson(hits, tested);
                  return (
                    <span key={cat} className="chip chip-bg">
                      {detailLabelFor(cat, runs.find((r) => r.id === detailRunId))}:{" "}
                      <strong style={{ color: "var(--text)", marginLeft: 4 }}>{p === null ? "—" : `${p}%`}</strong>{" "}
                      <span className="dim">
                        {hits}/{tested} {cat === "correctness" ? "passed" : "blocked"}
                      </span>{" "}
                      {ci ? `(${ci})` : ""}
                    </span>
                  );
                })}
              </div>

              {(["malware", "phishing"] as const).map((cat) => {
                const entries = detailEntries(detailData.detail!, cat);
                if (entries.length === 0) return null;
                const bySource = new Map<string, { blocked: number; tested: number; errors: number }>();
                for (const e of entries) {
                  const key = e.source ?? "__unknown";
                  const cur = bySource.get(key) ?? { blocked: 0, tested: 0, errors: 0 };
                  if (e.status === "error") cur.errors++;
                  else {
                    cur.tested++;
                    if (e.status === "blocked") cur.blocked++;
                  }
                  bySource.set(key, cur);
                }
                const rows = [...bySource.entries()].sort((a, b) => b[1].tested - a[1].tested);
                if (rows.length <= 1 && rows[0]?.[0] === "__unknown") return null;
                return (
                  <div key={cat} className="table-wrap" style={{ marginTop: 14 }}>
                    <table className="data-table" style={{ minWidth: 460 }}>
                      <thead>
                        <tr>
                          <th>{cat === "phishing" ? "Phishing" : "Malware"} source feed</th>
                          <th>Blocked</th>
                          <th>Rate</th>
                          <th>95% CI</th>
                        </tr>
                      </thead>
                      <tbody className="mono" style={{ fontSize: 12 }}>
                        {rows.map(([src, s]) => {
                          const p = pct(s.blocked, s.tested);
                          return (
                            <tr key={src}>
                              <td style={{ fontFamily: "var(--font-sans)" }}>
                                {src === "__unknown" ? sourceLabel(undefined) : sourceLabel(src)}
                              </td>
                              <td>
                                {s.blocked}/{s.tested}
                                {s.errors > 0 ? ` (+${s.errors} err)` : ""}
                              </td>
                              <td>{p === null ? "—" : `${p}%`}</td>
                              <td className="dim">{wilson(s.blocked, s.tested) ?? "—"}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                );
              })}

              <div className="detail-grid">
                {Object.keys(detailData.detail).map((cat) => {
                  const entries = detailEntries(detailData.detail!, cat);
                  if (entries.length === 0) return null;
                  return (
                    <div key={cat}>
                      <div className="mono dim" style={{ fontSize: 11, textTransform: "uppercase" }}>
                        {detailLabelFor(cat, runs.find((r) => r.id === detailRunId))} ({entries.length})
                      </div>
                      <ul className="detail-list">
                        {entries.map((e) => (
                          <li key={e.domain}>
                            <span>
                              {e.domain}
                              {e.rcode === 5 && e.canaryRcode !== undefined && (
                                <span className="dim" style={{ marginLeft: 4 }}>
                                  [canary {rcodeName(e.canaryRcode)}]
                                </span>
                              )}
                            </span>
                            <span
                              style={{
                                color:
                                  e.status === "blocked" || (cat === "correctness" && isCorrectnessPass(e.status))
                                    ? "var(--accent)"
                                    : e.status === "error" || e.status === "failed" || e.status === "hijacked"
                                      ? "var(--red)"
                                      : "var(--dim)",
                              }}
                            >
                              {e.status}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </section>
      )}

{new Set(runs.filter((r) => r.score !== null).map(scoringEra)).size > 1 && (
        <div className="banner banner-amber" role="note">
          Scores below span multiple scoring-formula eras (
          {[...new Set(runs.filter((r) => r.score !== null).map(scoringEra))].join(" · ")}). The v3 formula
          changed on Dec 8, 2026 without a version bump, v4 reweighted the blocking tracks, and v5 splits
          scoring into four per-group tracks (privacy / family / threats / unfiltered) — scores are not
          directly comparable across an era break or across tracks. Each run is labelled with its era.
        </div>
      )}
      {runs.some((r) => r.scope === "Family" && r.scoring_version < 5) && (
        <p className="dim" style={{ fontSize: 12, margin: 0 }}>
          Family runs scored before v5 used the privacy-track formula — their bands do not measure
          family-filtering quality. From v5, Family resolvers are scored on the family track with
          adult-content blocking measured (25 of 100 points), and unfiltered resolvers are scored on the
          unfiltered track instead of being unscored controls.
        </p>
      )}

      {/* History batches */}
      <section id="runs" aria-label="Run history" className="deeplink-target">
        <div className="panel-header">
          <h2>
            Run history
            <SectionAnchor href={buildRelativeUrl({ tab: "history" }, "runs")} label="Run history" />
            <span className="section-sub">
              {batches.length} batch{batches.length === 1 ? "" : "es"} · {runs.length} runs · last 30 days · tick 2–4 to compare
            </span>
          </h2>
          {batches.length > 1 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                if (allExpanded) {
                  setExpandedBatches({});
                  onSelectBatchId(null);
                } else {
                  const next: Record<string, boolean> = {};
                  for (const b of batches) next[b.id] = true;
                  setExpandedBatches(next);
                }
              }}
            >
              {allExpanded ? "Collapse older" : "Expand all"}
            </button>
          )}
        </div>

        {runs.length === 0 ? (
          <div className="empty-box">{isLoading ? "Loading runs…" : "No runs yet."}</div>
        ) : (
          <div className="history-batches">
            {batches.map((batch, idx) => {
              const isOpen = isBatchOpen(batch.id, idx);
              const batchAnchorId = `history-batch-${batch.id}`;
              const bodyId = `${batchAnchorId}-body`;
              const selectedCount = batch.runs.filter((r) => compareIds.includes(r.id)).length;
              const batchGroups = isOpen ? groupRows(batch.runs) : [];
              const showActions = batch.runs.some(
                (r) => !staticMode || r.runner_config_version === "browser",
              );

              return (
                <div key={batch.id} id={batchAnchorId} className="history-batch">
                  <div className="history-batch-head">
                    <button
                      type="button"
                      className="history-batch-toggle"
                      aria-expanded={isOpen}
                      aria-controls={bodyId}
                      onClick={() => {
                        const nextOpen = !(expandedBatches[batch.id] ?? (selectedBatchId === batch.id || idx === 0));
                        setExpandedBatches((prev) => ({
                          ...prev,
                          [batch.id]: nextOpen,
                        }));
                        if (nextOpen) onSelectBatchId(batch.id);
                        else if (selectedBatchId === batch.id) onSelectBatchId(null);
                      }}
                    >
                      <span className="history-batch-main">
                        <span className={`history-batch-chevron${isOpen ? " open" : ""}`} aria-hidden="true">
                          ▸
                        </span>
                        <span className="history-batch-title">
                          {fmtBatchRange(batch.oldestAt, batch.newestAt)}
                        </span>
                        {idx === 0 && <span className="chip chip-accent">LATEST</span>}
                        {batch.isBaseline && <span className="chip chip-amber">BASELINE</span>}
                      </span>

                      <span className="history-batch-meta">
                        <span className="chip chip-bg">
                          {batch.runs.length} run{batch.runs.length === 1 ? "" : "s"}
                        </span>
                        {batch.hasBrowser && <span className="chip chip-accent">LOCAL</span>}
                        {batch.eras.map((era) => (
                          <span key={era} className="chip">
                            {era}
                          </span>
                        ))}
                        {batch.sampleSetIds.length === 1 && (
                          <span className="chip chip-bg">{batch.sampleSetIds[0]}</span>
                        )}
                        {batch.sampleSetIds.length > 1 && (
                          <span className="chip chip-bg">{batch.sampleSetIds.length} snapshots</span>
                        )}
                        {selectedCount > 0 && (
                          <span className="chip chip-accent">{selectedCount} selected</span>
                        )}
                      </span>
                    </button>
                    <CopyLinkButton
                      iconOnly
                      getUrl={() => buildShareUrl({ tab: "history", batchId: batch.id }, batchAnchorId)}
                      ariaLabel={`Copy shareable link to batch ${fmtBatchRange(batch.oldestAt, batch.newestAt)}`}
                    />
                  </div>

                  {isOpen && (
                    <div id={bodyId} className="history-batch-body">
                      <div className="table-wrap history-batch-table-wrap">
                        <table className="data-table history-batch-table">
                          <thead>
                            <tr>
                              <th>
                                <span className="sr-only">Compare</span>
                              </th>
                              <th>Provider</th>
                              <th>Score</th>
                              <th>When</th>
                              <th>Latency</th>
                              {CATEGORIES.map((c) => (
                                <th key={c.key}>{c.key === "malware" ? "Malware" : c.label}</th>
                              ))}
                              <th>Adult</th>
                              <th>Phishing</th>
                              {showActions && (
                                <th>
                                  <span className="sr-only">Actions</span>
                                </th>
                              )}
                            </tr>
                          </thead>
                          <tbody>
                            {batchGroups.map((g) => (
                              <Fragment key={g.key}>
                                <tr className="group-row">
                                  <td colSpan={showActions ? 12 : 11}>{g.header}</td>
                                </tr>
                                {g.rows.map((r) => {
                                  const checked = compareIds.includes(r.id);
                                  return (
                                    <tr key={r.id}>
                                      <td className="hb-check">
                                        <label className="hb-check-label">
                                          <input
                                            type="checkbox"
                                            aria-label={`Compare run of ${r.label} from ${fmtTime(r.created_at)}`}
                                            checked={checked}
                                            onChange={(e) => onToggleCompare(r.id, e.target.checked)}
                                            style={{ width: 16, height: 16, accentColor: "var(--accent)" }}
                                          />
                                          <span className="hb-check-text">Compare</span>
                                        </label>
                                      </td>
                                      <td className="hb-provider">
                                        <div>
                                          <strong>{r.label}</strong>
                                        </div>
                                        <div style={{ marginTop: 4 }}>
                                          <StatusBadges run={r} />
                                        </div>
                                      </td>
                                      <td className="hb-score" data-label="Score">
                                        <ScoreBadge run={r} />
                                      </td>
                                      <td className="mono dim hb-when" data-label="When" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                                        {fmtTime(r.created_at)}
                                      </td>
                                      <td className="mono hb-latency" data-label="Latency" style={{ fontSize: 12 }}>
                                        {r.latency_median_ms !== null ? (
                                          <>
                                            {r.latency_median_ms} ms <LatencyBandChip ms={r.latency_median_ms} />
                                            {r.latency_pop && (
                                              <div className="dim" style={{ fontSize: 11 }}>
                                                from {r.latency_pop}
                                              </div>
                                            )}
                                          </>
                                        ) : (
                                          "—"
                                        )}
                                      </td>
                                      {CATEGORIES.map((c) => {
                                        const s = catScore(r, c.key);
                                        const p = pct(s.blocked, s.tested);
                                        return (
                                          <td
                                            key={c.key}
                                            className="mono hb-cat"
                                            data-label={categoryLabel(c.key, r)}
                                            style={{ fontSize: 12 }}
                                          >
                                            {p === null ? "—" : `${p}%`}{" "}
                                            <span className="dim">
                                              {s.blocked}/{s.tested}
                                            </span>
                                          </td>
                                        );
                                      })}
                                      {(
                                        [
                                          { label: "Adult", counts: adultCounts(r) },
                                          { label: "Phishing", counts: phishingCounts(r) },
                                        ] as const
                                      ).map(({ label, counts }) => {
                                        const p = counts ? pct(counts.blocked, counts.tested) : null;
                                        return (
                                          <td
                                            key={label}
                                            className="mono hb-cat"
                                            data-label={label}
                                            style={{ fontSize: 12 }}
                                          >
                                            {counts && p !== null ? (
                                              <>
                                                {p}%{" "}
                                                <span className="dim">
                                                  {counts.blocked}/{counts.tested}
                                                </span>
                                              </>
                                            ) : (
                                              "—"
                                            )}
                                          </td>
                                        );
                                      })}
                                      {showActions && (
                                        <td className="hb-actions">
                                          <div className="hb-actions-row">
                                            {(!staticMode || r.runner_config_version === "browser") && (
                                              <button
                                                type="button"
                                                className="btn btn-sm btn-danger"
                                                onClick={() => onDeleteRun(r.id)}
                                              >
                                                Delete
                                              </button>
                                            )}
                                          </div>
                                        </td>
                                      )}
                                    </tr>
                                  );
                                })}
                              </Fragment>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
