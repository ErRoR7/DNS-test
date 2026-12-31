import { useMemo, useState } from "react";
import type { Run } from "../../../shared/types";
import { buildRelativeUrl, buildShareUrl } from "../deeplink";
import {
  adultCounts,
  correctnessCounts,
  fmtTime,
  groupedProvidersForTrends,
  pct,
  phishingCounts,
  protocolPoints,
  runBandLabel,
  scoreLabel,
  scoringEra,
} from "../format";
import { CopyLinkButton, SectionAnchor } from "./RunPrimitives";

interface TrendsChartProps {
  runs: Run[];
  fixedProviderKey?: string;
  embedded?: boolean;
  selectedKey?: string;
  onSelectKey?: (key: string) => void;
}

export function TrendsChart({
  runs,
  fixedProviderKey,
  embedded,
  selectedKey: controlledKey,
  onSelectKey,
}: TrendsChartProps) {
  // Dropdown organized by leaderboard group (Privacy, Family, Threat,
  // Unfiltered), ranked by latest score within each group.
  const trendGroups = useMemo(() => groupedProvidersForTrends(runs), [runs]);
  const providersWithHistory = useMemo(() => trendGroups.flatMap((g) => g.providers), [trendGroups]);

  const [internalKey, setInternalKey] = useState<string>("");
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const selectedKey = controlledKey !== undefined ? controlledKey : internalKey;
  const setSelectedKey = (key: string) => {
    if (onSelectKey) onSelectKey(key);
    else setInternalKey(key);
  };
  const resolvedSelected = providersWithHistory.some((p) => p.key === selectedKey) ? selectedKey : "";
  const activeKey = fixedProviderKey ?? (resolvedSelected || providersWithHistory[0]?.key || "");

  const series = useMemo(() => {
    return runs
      .filter((r) => r.provider_key === activeKey)
      .sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime());
  }, [runs, activeKey]);

  if (!fixedProviderKey && providersWithHistory.length === 0) return null;
  if (fixedProviderKey && series.length < 2) {
    if (!embedded) return null;
    return (
      <div className="empty-box" style={{ padding: "18px 14px", fontSize: 12 }}>
        {series.length === 0
          ? "No historical runs recorded for this resolver yet."
          : "Only 1 run recorded so far — future daily snapshots will plot trends over time."}
      </div>
    );
  }

  const shortEraLabel = (era: string): string => {
    if (era.includes("pre-Dec 8")) return "v3 pre";
    if (era.includes("post-Dec 8")) return "v3 post";
    if (era.includes("baseline")) return era.replace(" baseline (partial)", " base");
    return era;
  };

  const width = 960;
  const height = 264;
  const padL = 42;
  const padR = 18;
  const padT = 44;
  const padB = 30;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const xAt = (i: number) =>
    series.length <= 1 ? padL + innerW / 2 : padL + (i / (series.length - 1)) * innerW;
  const yAt = (v: number) => padT + innerH - (Math.max(0, Math.min(100, v)) / 100) * innerH;

  const buildPath = (getter: (r: Run) => number | null): string => {
    const pts: string[] = [];
    series.forEach((r, i) => {
      const v = getter(r);
      if (v === null) return;
      pts.push(`${pts.length === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`);
    });
    return pts.join(" ");
  };

  // Break the composite-score line at scoring-era changes (v3 pre/post the
  // 2026-12-08T04:04:18Z formula change, baseline imports, v4, and the v5
  // per-group tracks): joining
  // across a break would draw a fake jump. Raw ads/malware rates stay
  // continuous — they are measurements, not formula outputs.
  const scoreSegments: string[] = [];
  {
    let pts: string[] = [];
    let prevEra: string | null = null;
    series.forEach((r, i) => {
      const era = scoringEra(r);
      if (era !== prevEra && pts.length > 0) {
        scoreSegments.push(pts.join(" "));
        pts = [];
      }
      prevEra = era;
      if (r.score !== null) pts.push(`${pts.length === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(r.score).toFixed(1)}`);
    });
    if (pts.length > 0) scoreSegments.push(pts.join(" "));
  }
  const eraBreaks = series
    .map((r, i) => ({ r, i, era: scoringEra(r) }))
    .filter((x, idx, arr) => idx > 0 && x.era !== arr[idx - 1]!.era);

  // Place short era labels above the top gridline across up to 3 rows so
  // clustered breaks never overlap or clip at the SVG top edge.
  const placedEraLabels: Array<{ r: Run; i: number; era: string; short: string; x: number; y: number; anchor: "start" | "end" }> = [];
  {
    const rowEnds = [-Infinity, -Infinity, -Infinity];
    const rowYs = [13, 26, 39];
    for (const b of eraBreaks) {
      const x = xAt(b.i);
      const short = `${shortEraLabel(b.era)} →`;
      const estW = short.length * 7.8 + 10;
      const anchor: "start" | "end" = x + 4 + estW > width - padR ? "end" : "start";
      const startX = anchor === "start" ? x + 4 : x - 4 - estW;
      const endX = startX + estW;
      let row = 0;
      while (row < rowEnds.length - 1 && startX < rowEnds[row]! + 6) {
        row++;
      }
      rowEnds[row] = Math.max(rowEnds[row]!, endX);
      placedEraLabels.push({ ...b, short, x, y: rowYs[row]!, anchor });
    }
  }

  const erasPresent = [...new Set(series.map(scoringEra))];
  const activeLabel =
    series[series.length - 1]?.label ?? providersWithHistory.find((x) => x.key === activeKey)?.label ?? activeKey;
  const scored = series.filter((r) => r.score !== null);
  const chartLabel =
    `Line chart of ${activeLabel} over ${series.length} runs: composite score, ads blocked percent, ` +
    `and malware blocked percent on a 0 to 100 scale.` +
    (scored.length
      ? ` Latest score ${scored[scored.length - 1]!.score} (${scoringEra(scored[scored.length - 1]!)}).`
      : "") +
    (eraBreaks.length
      ? ` The score line breaks at ${eraBreaks.length} scoring-formula change${eraBreaks.length === 1 ? "" : "s"}; scores are not comparable across a break.`
      : "");
  const adsPath = buildPath((r) => pct(r.ads_blocked, r.ads_tested));
  const malPath = buildPath((r) => pct(r.malware_blocked, r.malware_tested));

  const safeIdx = hoveredIdx !== null && hoveredIdx >= 0 && hoveredIdx < series.length ? hoveredIdx : null;
  const activeRun = safeIdx !== null ? series[safeIdx]! : null;
  const activeX = safeIdx !== null ? xAt(safeIdx) : 0;
  const activePctX = (activeX / width) * 100;
  const tooltipAlignRight = activePctX > 66;

  const fmtStat = (blocked: number, tested: number) => {
    const p = pct(blocked, tested);
    return p === null ? "—" : `${p}% (${blocked}/${tested})`;
  };

  const chartBody = (
    <>
      {!embedded && (
        <div className="panel-header">
          <h2>
            Historical trends
            <SectionAnchor
              href={buildRelativeUrl({ tab: "history", trendKey: activeKey }, "trends")}
              label="Historical trends"
            />
            <span className="section-sub">{series.length} runs plotted (0–100 scale) · hover points for details</span>
          </h2>
          {!fixedProviderKey && (
            <div className="panel-header-actions">
              <select
                aria-label="Select provider for trend chart"
                className="input"
                value={activeKey}
                onChange={(e) => {
                  setSelectedKey(e.target.value);
                  setHoveredIdx(null);
                }}
              >
                {trendGroups.map((g) => (
                  <optgroup key={g.key} label={g.header}>
                    {g.providers.map((p) => (
                      <option key={p.key} value={p.key}>
                        {p.label}
                        {p.score !== null ? ` · ${p.score}` : ""} ({p.count} runs)
                      </option>
                    ))}
                  </optgroup>
                ))}
              </select>
              <CopyLinkButton
                getUrl={() => buildShareUrl({ tab: "history", trendKey: activeKey }, "trends")}
                ariaLabel={`Copy shareable link to ${activeKey} trends`}
              />
            </div>
          )}
        </div>
      )}
      {embedded && (
        <p className="mono dim" style={{ fontSize: 11, margin: "0 0 8px" }}>
          {series.length} runs plotted (0–100 scale) · hover or tap points for details
        </p>
      )}

      <div className="trends-chart-wrap" onMouseLeave={() => setHoveredIdx(null)}>
        <div className="trends-svg-scroll">
        <svg viewBox={`0 0 ${width} ${height}`} role="group" aria-label={chartLabel} className="trends-svg">
          {[0, 25, 50, 75, 100].map((tick) => (
            <g key={tick}>
              <line
                x1={padL}
                x2={width - padR}
                y1={yAt(tick)}
                y2={yAt(tick)}
                stroke="var(--border)"
                strokeDasharray={tick === 0 || tick === 100 ? undefined : "3 3"}
              />
              <text
                x={padL - 8}
                y={yAt(tick) + 4}
                textAnchor="end"
                fill="var(--dim)"
                fontSize="13"
                fontFamily="var(--font-mono)"
              >
                {tick}
              </text>
            </g>
          ))}

          {adsPath && <path d={adsPath} fill="none" stroke="var(--amber)" strokeWidth="2" strokeOpacity="0.88" />}
          {malPath && <path d={malPath} fill="none" stroke="var(--coral)" strokeWidth="2" strokeOpacity="0.88" />}
          {scoreSegments.map((d, i) => (
            <path key={i} d={d} fill="none" stroke="var(--accent)" strokeWidth="2.6" />
          ))}
          {placedEraLabels.map(({ r, era, short, x, y, anchor }) => (
            <g key={`era-${r.id}`}>
              <title>{era}</title>
              <line
                x1={x}
                x2={x}
                y1={padT}
                y2={height - padB}
                stroke="var(--amber)"
                strokeDasharray="4 3"
                strokeOpacity="0.8"
                pointerEvents="none"
              />
              <text
                x={anchor === "start" ? x + 4 : x - 4}
                y={y}
                textAnchor={anchor}
                fill="var(--amber)"
                fontSize="12"
                fontFamily="var(--font-mono)"
              >
                {short}
              </text>
            </g>
          ))}

          {/* Vertical crosshair for the hovered run */}
          {safeIdx !== null && (
            <line
              x1={activeX}
              x2={activeX}
              y1={padT}
              y2={padT + innerH}
              stroke="var(--border-strong)"
              strokeWidth="1.2"
              strokeDasharray="3 3"
              pointerEvents="none"
            />
          )}

          {series.map((r, i) => {
            const x = xAt(i);
            const isHovered = i === safeIdx;
            const adsP = pct(r.ads_blocked, r.ads_tested);
            const malP = pct(r.malware_blocked, r.malware_tested);

            // Wide invisible hit column spanning halfway to adjacent points
            const leftX = i === 0 ? padL : (xAt(i - 1) + x) / 2;
            const rightX = i === series.length - 1 ? width - padR : (x + xAt(i + 1)) / 2;

            return (
              <g key={r.id}>
                {adsP !== null && (
                  <circle
                    cx={x}
                    cy={yAt(adsP)}
                    r={isHovered ? 5.5 : 2.8}
                    fill="var(--amber)"
                    stroke={isHovered ? "var(--bg)" : "none"}
                    strokeWidth={isHovered ? 1.5 : 0}
                    pointerEvents="none"
                  />
                )}
                {malP !== null && (
                  <circle
                    cx={x}
                    cy={yAt(malP)}
                    r={isHovered ? 5.5 : 2.8}
                    fill="var(--coral)"
                    stroke={isHovered ? "var(--bg)" : "none"}
                    strokeWidth={isHovered ? 1.5 : 0}
                    pointerEvents="none"
                  />
                )}
                {r.score !== null && (
                  <circle
                    cx={x}
                    cy={yAt(r.score)}
                    r={isHovered ? 6.5 : 3.8}
                    fill="var(--accent)"
                    stroke={isHovered ? "var(--bg)" : "none"}
                    strokeWidth={isHovered ? 2 : 0}
                    pointerEvents="none"
                  />
                )}
                {(i === 0 || i === series.length - 1 || i === Math.floor(series.length / 2)) && (
                  <text
                    x={x}
                    y={height - 6}
                    textAnchor={i === 0 ? "start" : i === series.length - 1 ? "end" : "middle"}
                    fill="var(--dim)"
                    fontSize="13"
                    fontFamily="var(--font-mono)"
                    pointerEvents="none"
                  >
                    {fmtTime(r.created_at)}
                  </text>
                )}

                <rect
                  className="trend-hit-col"
                  role="button"
                  x={leftX}
                  y={padT}
                  width={Math.max(8, rightX - leftX)}
                  height={innerH}
                  fill="transparent"
                  style={{ cursor: "crosshair" }}
                  tabIndex={0}
                  aria-label={`${fmtTime(r.created_at)} · Score ${r.score ?? scoreLabel(r)} · ${scoringEra(r)}`}
                  onMouseEnter={() => setHoveredIdx(i)}
                  onFocus={() => setHoveredIdx(i)}
                  onBlur={() => setHoveredIdx((cur) => (cur === i ? null : cur))}
                  onClick={() => setHoveredIdx(i)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setHoveredIdx(i);
                    } else if (e.key === "Escape") {
                      e.preventDefault();
                      setHoveredIdx(null);
                    }
                  }}
                />
              </g>
            );
          })}
        </svg>
        </div>

        {activeRun && (
          <div
            className="trends-tooltip"
            style={{
              left: tooltipAlignRight
                ? undefined
                : `clamp(8px, calc(${activePctX.toFixed(1)}% + 12px), calc(100% - 250px))`,
              right: tooltipAlignRight
                ? `clamp(8px, calc(${(100 - activePctX).toFixed(1)}% + 12px), calc(100% - 250px))`
                : undefined,
            }}
            role="status"
          >
            <div className="trends-tooltip-head">
              <strong>{fmtTime(activeRun.created_at)}</strong>
              <span className="muted small">
                {scoringEra(activeRun)} · {activeRun.runner_config_version === "browser" ? "Browser" : "Server"}
              </span>
            </div>
            <div className="trends-tooltip-grid">
              <span style={{ color: "var(--accent)" }}>Score</span>
              <strong>
                {activeRun.score !== null
                  ? `${activeRun.score}${runBandLabel(activeRun) ? ` · ${runBandLabel(activeRun)}` : ""}`
                  : scoreLabel(activeRun)}
              </strong>

              <span style={{ color: "var(--amber)" }}>Ads</span>
              <span>{fmtStat(activeRun.ads_blocked, activeRun.ads_tested)}</span>

              <span className="muted">Trackers</span>
              <span>{fmtStat(activeRun.trackers_blocked, activeRun.trackers_tested)}</span>

              <span style={{ color: "var(--coral)" }}>Malware</span>
              <span>{fmtStat(activeRun.malware_blocked, activeRun.malware_tested)}</span>

              {activeRun.nrd_tested > 0 && (
                <>
                  <span className="muted">NRD</span>
                  <span>{fmtStat(activeRun.nrd_blocked, activeRun.nrd_tested)}</span>
                </>
              )}

              {(() => {
                const adult = adultCounts(activeRun);
                return adult && adult.tested > 0 ? (
                  <>
                    <span className="muted">Adult</span>
                    <span>{fmtStat(adult.blocked, adult.tested)}</span>
                  </>
                ) : null;
              })()}

              {(() => {
                const phish = phishingCounts(activeRun);
                return phish && phish.tested > 0 ? (
                  <>
                    <span className="muted">Phishing</span>
                    <span>{fmtStat(phish.blocked, phish.tested)}</span>
                  </>
                ) : null;
              })()}

              {(() => {
                const correct = correctnessCounts(activeRun);
                return correct && correct.tested > 0 ? (
                  <>
                    <span className="muted">Correctness</span>
                    <span>{fmtStat(correct.blocked, correct.tested)} passed</span>
                  </>
                ) : null;
              })()}

              {protocolPoints(activeRun) !== null && (
                <>
                  <span className="muted">Protocol</span>
                  <span>{protocolPoints(activeRun)}/10 (DoH + DoT)</span>
                </>
              )}

              <span className="muted">Latency</span>
              <span>
                {activeRun.latency_median_ms !== null ? `${activeRun.latency_median_ms.toFixed(1)} ms` : "—"}
                {activeRun.latency_p95_ms !== null ? ` (p95 ${activeRun.latency_p95_ms.toFixed(1)})` : ""}
              </span>

              <span className="muted">DNSSEC</span>
              <span>{activeRun.dnssec_level ?? "—"}</span>

              <span className="muted">Overblock</span>
              <span>
                T1 {activeRun.tier1_blocked}/{activeRun.tier1_tested} · T2 {activeRun.tier2_blocked}/
                {activeRun.tier2_tested}
              </span>
            </div>
          </div>
        )}
      </div>

      {erasPresent.length > 1 && (
        <p className="dim" style={{ fontSize: 12, margin: "8px 0 0" }}>
          Score line breaks where the scoring formula changed ({erasPresent.join(" → ")}; the v3 formula
          changed 2026-12-08 04:04:18 UTC without a version bump, so earlier Dec 8 runs are still the old
          formula, and v5 scores each group on its own track). Do not read a jump across a break as a
          resolver getting better or worse.
        </p>
      )}
      <div className="chip-row" style={{ marginTop: 8, gap: 12 }}>
        <span className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
          ● Composite Score
        </span>
        <span className="mono" style={{ fontSize: 11, color: "var(--amber)" }}>
          ● Ads Blocked %
        </span>
        <span className="mono" style={{ fontSize: 11, color: "var(--coral)" }}>
          ● Malware Blocked %
        </span>
      </div>
    </>
  );

  if (embedded) {
    return <div className="trends-embedded">{chartBody}</div>;
  }

  return (
    <section id="trends" aria-label="Historical trend chart" className="panel deeplink-target">
      {chartBody}
    </section>
  );
}
