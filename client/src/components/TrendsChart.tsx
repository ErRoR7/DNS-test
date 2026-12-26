import { useMemo, useState } from "react";
import type { Run } from "../../../shared/types";
import { fmtTime, pct, scoringEra } from "../format";

interface TrendsChartProps {
  runs: Run[];
}

export function TrendsChart({ runs }: TrendsChartProps) {
  const providersWithHistory = useMemo(() => {
    const counts = new Map<string, { key: string; label: string; count: number }>();
    for (const r of runs) {
      const cur = counts.get(r.provider_key);
      if (cur) cur.count++;
      else counts.set(r.provider_key, { key: r.provider_key, label: r.label, count: 1 });
    }
    return [...counts.values()]
      .filter((p) => p.count >= 2)
      .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  }, [runs]);

  const [selectedKey, setSelectedKey] = useState<string>("");
  const activeKey = selectedKey || providersWithHistory[0]?.key || "";

  const series = useMemo(() => {
    return runs
      .filter((r) => r.provider_key === activeKey)
      .sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime());
  }, [runs, activeKey]);

  if (providersWithHistory.length === 0) return null;

  const width = 680;
  const height = 180;
  const padL = 36;
  const padR = 16;
  const padT = 16;
  const padB = 28;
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
  // 2026-12-08T04:04:18Z formula change, baseline imports, and v4): joining
  // across a break would draw a fake jump. Raw ads/malware rates stay
  // continuous — they are measurements,
  // not formula outputs.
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
  const erasPresent = [...new Set(series.map(scoringEra))];
  const activeLabel = providersWithHistory.find((x) => x.key === activeKey)?.label ?? activeKey;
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

  return (
    <section aria-label="Historical trend chart" className="panel">
      <div className="panel-header">
        <h2>
          Historical trends
          <span className="section-sub">{series.length} runs plotted (0–100 scale)</span>
        </h2>
        <select
          aria-label="Select provider for trend chart"
          className="input"
          value={activeKey}
          onChange={(e) => setSelectedKey(e.target.value)}
        >
          {providersWithHistory.map((p) => (
            <option key={p.key} value={p.key}>
              {p.label} ({p.count} runs)
            </option>
          ))}
        </select>
      </div>

      <div style={{ overflowX: "auto" }}>
        <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={chartLabel} style={{ width: "100%", maxWidth: width, height: "auto", display: "block" }}>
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
              <text x={padL - 6} y={yAt(tick) + 4} textAnchor="end" fill="var(--dim)" fontSize="10" fontFamily="var(--font-mono)">
                {tick}
              </text>
            </g>
          ))}

          {adsPath && <path d={adsPath} fill="none" stroke="var(--amber)" strokeWidth="1.8" strokeOpacity="0.85" />}
          {malPath && <path d={malPath} fill="none" stroke="var(--coral)" strokeWidth="1.8" strokeOpacity="0.85" />}
          {scoreSegments.map((d, i) => (
            <path key={i} d={d} fill="none" stroke="var(--accent)" strokeWidth="2.4" />
          ))}
          {eraBreaks.map(({ r, i, era }) => (
            <g key={`era-${r.id}`}>
              <line
                x1={xAt(i)}
                x2={xAt(i)}
                y1={padT}
                y2={height - padB}
                stroke="var(--amber)"
                strokeDasharray="4 3"
                strokeOpacity="0.8"
              />
              <text x={xAt(i) + 4} y={padT + 10} fill="var(--amber)" fontSize="10" fontFamily="var(--font-mono)">
                {era} →
              </text>
            </g>
          ))}

          {series.map((r, i) => (
            <g key={r.id}>
              {r.score !== null && (
                <circle cx={xAt(i)} cy={yAt(r.score)} r="3.5" fill="var(--accent)">
                  <title>{`${fmtTime(r.created_at)} · Score ${r.score} · ${scoringEra(r)}`}</title>
                </circle>
              )}
              {(i === 0 || i === series.length - 1 || i === Math.floor(series.length / 2)) && (
                <text
                  x={xAt(i)}
                  y={height - 6}
                  textAnchor={i === 0 ? "start" : i === series.length - 1 ? "end" : "middle"}
                  fill="var(--dim)"
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                >
                  {fmtTime(r.created_at)}
                </text>
              )}
            </g>
          ))}
        </svg>
      </div>

      {erasPresent.length > 1 && (
        <p className="dim" style={{ fontSize: 12, margin: "8px 0 0" }}>
          Score line breaks where the scoring formula changed ({erasPresent.join(" → ")}; the v3 formula
          changed 2026-12-08 04:04:18 UTC without a version bump, so earlier Dec 8 runs are still the old
          formula). Do not read a jump across a break as a resolver getting better or worse.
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
    </section>
  );
}
