import { useMemo, useState } from "react";
import type { Run } from "../../../shared/types";
import { fmtTime, pct } from "../format";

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

  const scorePath = buildPath((r) => r.score);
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
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", maxWidth: width, height: "auto", display: "block" }}>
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
          {scorePath && <path d={scorePath} fill="none" stroke="var(--accent)" strokeWidth="2.4" />}

          {series.map((r, i) => (
            <g key={r.id}>
              {r.score !== null && (
                <circle cx={xAt(i)} cy={yAt(r.score)} r="3.5" fill="var(--accent)">
                  <title>{`${fmtTime(r.created_at)} · Score ${r.score}`}</title>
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
