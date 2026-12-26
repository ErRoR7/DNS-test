import { Fragment, useMemo } from "react";
import type { DiffCategory, Job, Provider, Run, RunDetail } from "../../../shared/types";
import {
  CATEGORIES,
  catScore,
  DETAIL_LABELS,
  dnssecLabel,
  fmtTime,
  GROUP_ORDER,
  groupHeader,
  latencyBand,
  pct,
  rcodeName,
  runBandLabel,
  scoreLabel,
  scoringEra,
  sourceLabel,
  wilson,
} from "../format";
import { JobChip, LatencyBandChip, ScoreBadge, StatusBadges } from "./RunPrimitives";
import { TrendsChart } from "./TrendsChart";

interface HistoryViewProps {
  runs: Run[];
  providers: Provider[];
  jobByKey: Map<string, Job>;
  queuePosition: Map<number, number>;
  staticMode: boolean;
  isLoading: boolean;
  compareIds: number[];
  onToggleCompare: (runId: number, checked: boolean) => void;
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
  onRerun: (run: Run) => void;
}

export function HistoryView({
  runs,
  providers,
  jobByKey,
  queuePosition,
  staticMode,
  isLoading,
  compareIds,
  onToggleCompare,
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
  onRerun,
}: HistoryViewProps) {
  const groupOfRun = (r: Run): string => providers.find((p) => p.key === r.provider_key)?.group ?? "custom";

  const compareRuns = useMemo(
    () =>
      compareIds
        .map((id) => runs.find((r) => r.id === id))
        .filter((r): r is Run => !!r)
        .sort((a, b) => (GROUP_ORDER[groupOfRun(a)] ?? 3) - (GROUP_ORDER[groupOfRun(b)] ?? 3)),
    [compareIds, runs, providers],
  );
  const compareSampleMismatch =
    compareRuns.length > 1 && new Set(compareRuns.map((r) => r.sample_set_id)).size > 1;

  const historyGroups = useMemo(() => {
    const byGroup = new Map<string, Run[]>();
    for (const r of runs) {
      const g = groupOfRun(r);
      const arr = byGroup.get(g);
      if (arr) arr.push(r);
      else byGroup.set(g, [r]);
    }
    return [...byGroup.entries()]
      .sort((a, b) => (GROUP_ORDER[a[0]] ?? 3) - (GROUP_ORDER[b[0]] ?? 3))
      .map(([key, rows]) => ({ key, header: groupHeader(key), rows }));
  }, [runs, providers]);

  return (
    <div className="stack-lg">
      <TrendsChart runs={runs} />

      {/* Side-by-side comparison */}
      {compareRuns.length > 1 && (
        <section aria-label="Comparison" className="panel">
          <div className="panel-header">
            <h2>Side-by-side comparison ({compareRuns.length} runs)</h2>
            {compareRuns.length === 2 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => onSetDiffPair([compareRuns[0]!.id, compareRuns[1]!.id])}
              >
                Per-domain diff (A vs B)
              </button>
            )}
          </div>
{new Set(compareRuns.map(scoringEra)).size > 1 && (
            <div className="banner banner-amber" role="alert">
              These runs were scored under different formula eras ({compareRuns.map(scoringEra).join(" vs ")}).
              Composite scores are not directly comparable across an era break.
            </div>
          )}
          {compareSampleMismatch && (
            <div className="banner banner-amber" role="alert">
              These runs used different sample sets ({compareRuns.map((r) => r.sample_set_id || "—").join(" vs ")}).
              Re-run on a shared snapshot for an exact like-for-like comparison.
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
                    <td style={{ fontFamily: "var(--font-sans)" }}>{c.label}</td>
                    {compareRuns.map((r) => {
                      const s = catScore(r, c.key);
                      const p = pct(s.blocked, s.tested);
                      return <td key={r.id}>{p === null ? "—" : `${p}% (${s.blocked}/${s.tested})`}</td>;
                    })}
                  </tr>
                ))}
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
        <section aria-label="Per-domain diff" className="panel">
          <div className="panel-header">
            <h2>Per-domain diff</h2>
            <button type="button" className="btn btn-sm" onClick={() => onSetDiffPair(null)}>
              Close
            </button>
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
                      {DETAIL_LABELS[c.category] ?? c.category} · both blocked {c.both_blocked} · both allowed{" "}
                      {c.both_allowed}
                    </div>
                    {c.only_a.length > 0 && (
                      <div style={{ marginTop: 6 }}>
                        <div className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
                          Blocked by A only ({c.only_a.length})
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
                          Blocked by B only ({c.only_b.length})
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
        <section aria-label="Domain detail" className="panel">
          <div className="panel-header">
            <h2>Domain detail — {runs.find((r) => r.id === detailRunId)?.label ?? `#${detailRunId}`}</h2>
            <button type="button" className="btn btn-sm" onClick={() => onSetDetailRunId(null)}>
              Close
            </button>
          </div>
          {detailPending && <p className="dim">Loading per-domain records…</p>}
          {detailError && (
            <div className="banner banner-red" role="alert">
              {detailError.message}
            </div>
          )}
          {detailData && detailData.detail === null && (
            <p className="dim">
              No per-domain detail stored for this run (seeded/baseline runs store summary metrics only; run a live test
              for full per-domain evidence).
            </p>
          )}
          {detailData?.detail && (
            <>
              <div className="chip-row" style={{ gap: 8 }}>
                {(Object.keys(detailData.detail) as Array<keyof RunDetail>).map((cat) => {
                  const entries = detailData.detail?.[cat] ?? [];
                  if (entries.length === 0 || cat === "dnssec" || cat === "aaaa") return null;
                  const tested = entries.filter((e) => e.status !== "error").length;
                  const blocked = entries.filter((e) => e.status === "blocked").length;
                  const p = pct(blocked, tested);
                  const ci = wilson(blocked, tested);
                  return (
                    <span key={cat} className="chip chip-bg">
                      {DETAIL_LABELS[cat] ?? cat}: <strong style={{ color: "var(--text)", marginLeft: 4 }}>{p === null ? "—" : `${p}%`}</strong>{" "}
                      {ci ? `(${ci})` : ""}
                    </span>
                  );
                })}
              </div>

              {detailData.detail.malware.length > 0 && (() => {
                const bySource = new Map<string, { blocked: number; tested: number; errors: number }>();
                for (const e of detailData.detail.malware) {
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
                return (
                  <div className="table-wrap" style={{ marginTop: 14 }}>
                    <table className="data-table" style={{ minWidth: 460 }}>
                      <thead>
                        <tr>
                          <th>Malware source feed</th>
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
              })()}

              <div className="detail-grid">
                {(Object.keys(detailData.detail) as Array<keyof RunDetail>).map((cat) => {
                  const entries = detailData.detail?.[cat] ?? [];
                  if (entries.length === 0) return null;
                  return (
                    <div key={cat}>
                      <div className="mono dim" style={{ fontSize: 11, textTransform: "uppercase" }}>
                        {DETAIL_LABELS[cat] ?? cat} ({entries.length})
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
                                  e.status === "blocked"
                                    ? "var(--accent)"
                                    : e.status === "error"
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
          changed on Dec 8, 2026 without a version bump, and v4 changes weights again — scores are not
          directly comparable across an era break. Each run is labelled with its era.
        </div>
      )}
      {runs.some((r) => r.scope === "Family") && (
        <p className="dim" style={{ fontSize: 12, margin: 0 }}>
          Family-scope resolvers also block adult content and enforce safe search, but are scored on the
          privacy-track formula — the band does not measure family-filtering quality.
        </p>
      )}

      {/* History table */}
      <section aria-label="Run history">
        <div className="panel-header">
          <h2>
            Run history
            <span className="section-sub">tick 2–4 runs to compare · tick 2 to diff per-domain</span>
          </h2>
        </div>

        <div className="table-wrap">
          <table className="data-table">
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
                  <th key={c.key}>{c.label}</th>
                ))}
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {historyGroups.map((g) => (
                <Fragment key={g.key}>
                  <tr className="group-row">
                    <td colSpan={10}>{g.header}</td>
                  </tr>
                  {g.rows.map((r) => {
                    const checked = compareIds.includes(r.id);
                    const job = jobByKey.get(r.provider_key);
                    return (
                      <tr key={r.id}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Compare run of ${r.label} from ${fmtTime(r.created_at)}`}
                            checked={checked}
                            onChange={(e) => onToggleCompare(r.id, e.target.checked)}
                            style={{ width: 16, height: 16, accentColor: "var(--accent)" }}
                          />
                        </td>
                        <td>
                          <div>
                            <strong>{r.label}</strong>
                            {job && (
                              <span style={{ marginLeft: 8 }}>
                                <JobChip job={job} position={queuePosition.get(job.id)} />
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
                        <td className="mono dim" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
                          {fmtTime(r.created_at)}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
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
                            <td key={c.key} className="mono" style={{ fontSize: 12 }}>
                              {p === null ? "—" : `${p}%`}{" "}
                              <span className="dim">
                                {s.blocked}/{s.tested}
                              </span>
                            </td>
                          );
                        })}
                        <td>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={!!job}
                              onClick={() => onRerun(r)}
                            >
                              {job ? (job.status === "running" ? "Running…" : "Queued…") : "Re-run"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onSetDetailRunId(detailRunId === r.id ? null : r.id)}
                            >
                              Domains
                            </button>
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
                      </tr>
                    );
                  })}
                </Fragment>
              ))}
              {runs.length === 0 && (
                <tr>
                  <td colSpan={10} style={{ textAlign: "center", padding: 28 }} className="dim">
                    {isLoading ? "Loading runs…" : "No runs yet."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
