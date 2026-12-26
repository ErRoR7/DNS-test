import { useMemo, useState } from "react";
import type { Provider, Run } from "../../../shared/types";
import { pct as calcPct } from "../format";

function fmtMs(ms: number | null | undefined): string {
  return ms == null ? "—" : `${ms.toFixed(1)} ms`;
}

function fmtPct(blocked: number, tested: number): string {
  const p = calcPct(blocked, tested);
  return p == null ? "—" : `${p}%`;
}

function scoreClass(score: number): string {
  if (score >= 70) return "score-good";
  if (score >= 45) return "score-warn";
  return "score-bad";
}

interface CompareViewProps {
  providers: Provider[];
  latestByKey: Map<string, Run>;
  selectedKeys: string[];
  onSelectKeys: (keys: string[]) => void;
  onRerunProvider: (provider: Provider) => void;
}

const PRESETS: Array<{ label: string; keys: string[] }> = [
  { label: "Top Privacy", keys: ["controld-p2", "hagezi-pro", "hagezi-ultimate", "x-adguard"] },
  { label: "HaGeZi Tiers", keys: ["hagezi-light", "hagezi-normal", "hagezi-pro", "hagezi-ultimate"] },
  { label: "Security-Only", keys: ["quad9", "cloudflare-security", "opendns", "dns4eu"] },
  { label: "Unfiltered Controls", keys: ["cloudflare", "google", "quad9-unfiltered", "controld-p0"] },
];

export function CompareView({
  providers,
  latestByKey,
  selectedKeys,
  onSelectKeys,
  onRerunProvider,
}: CompareViewProps) {
  const [copied, setCopied] = useState<string | null>(null);

  const effectiveKeys = useMemo(() => {
    const valid = selectedKeys.filter((k) => providers.some((p) => p.key === k));
    if (valid.length >= 2) return valid.slice(0, 4);
    const defaults = ["controld-p2", "hagezi-pro", "quad9", "cloudflare"].filter((k) =>
      providers.some((p) => p.key === k),
    );
    return defaults.length >= 2 ? defaults : providers.slice(0, 3).map((p) => p.key);
  }, [selectedKeys, providers]);

  const cols = useMemo(
    () =>
      effectiveKeys
        .map((k) => {
          const provider = providers.find((p) => p.key === k);
          if (!provider) return null;
          return { provider, run: latestByKey.get(k) ?? null };
        })
        .filter((x): x is { provider: Provider; run: Run | null } => x !== null),
    [effectiveKeys, providers, latestByKey],
  );

  const toggleKey = (key: string) => {
    if (effectiveKeys.includes(key)) {
      if (effectiveKeys.length <= 2) return;
      onSelectKeys(effectiveKeys.filter((k) => k !== key));
    } else if (effectiveKeys.length < 4) {
      onSelectKeys([...effectiveKeys, key]);
    } else {
      onSelectKeys([...effectiveKeys.slice(1), key]);
    }
  };

  const copyVal = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      setTimeout(() => setCopied(null), 1500);
    } catch { /* ignore */ }
  };

  const bestScore = Math.max(...cols.map((c) => c.run?.score ?? -1));
  const bestLatency = Math.min(
    ...cols.map((c) => (c.run?.latency_median_ms != null ? c.run.latency_median_ms : Infinity)),
  );
  const pct = (b?: number | null, t?: number | null) => (t && t > 0 && b != null ? b / t : -1);
  const bestAds = Math.max(...cols.map((c) => pct(c.run?.ads_blocked, c.run?.ads_tested)));
  const bestTrk = Math.max(...cols.map((c) => pct(c.run?.trackers_blocked, c.run?.trackers_tested)));
  const bestMal = Math.max(...cols.map((c) => pct(c.run?.malware_blocked, c.run?.malware_tested)));

  return (
    <div className="compare-view">
      <div className="card">
        <div className="card-head">
          <div>
            <h2>Side-by-Side Resolver Compare</h2>
            <p className="muted">
              Pick 2 to 4 resolvers to compare blocking rates, latency, DNSSEC, overblocking, and setup endpoints.
            </p>
          </div>
          <div className="preset-row" role="group" aria-label="Comparison presets">
            {PRESETS.map((p) => (
              <button
                key={p.label}
                className="btn btn-sm"
                onClick={() => onSelectKeys(p.keys.filter((k) => providers.some((pr) => pr.key === k)))}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="compare-picker" role="group" aria-label="Resolvers to compare (pick 2 to 4)">
          {providers.map((p) => {
            const active = effectiveKeys.includes(p.key);
            return (
              <button
                key={p.key}
                aria-pressed={active}
                aria-label={`${active ? "Remove" : "Add"} ${p.label} ${active ? "from" : "to"} comparison`}
                className={`chip ${active ? "chip-active" : ""}`}
                onClick={() => toggleKey(p.key)}
                title={active ? "Remove from comparison" : "Add to comparison (max 4)"}
              >
                {p.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="card table-wrap">
        <table className="data-table compare-table">
          <thead>
            <tr>
              <th style={{ minWidth: 165 }}>Metric</th>
              {cols.map(({ provider }) => (
                <th key={provider.key} style={{ minWidth: 190 }}>
                  <div className="compare-col-head">
                    <strong>{provider.label}</strong>
                    <span
                      className="badge"
                      title={
                        provider.scope === "Family"
                          ? "Family scope: also blocks adult content; scored on the privacy-track formula"
                          : undefined
                      }
                    >
                      {provider.scope === "Family" ? "Family (adult-content)" : provider.scope}
                    </span>
                    <button
                      className="btn btn-xs"
                      onClick={() => onRerunProvider(provider)}
                      title="Re-run benchmark for this resolver"
                    >
                      Re-run
                    </button>
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Overall Score</strong></td>
              {cols.map(({ provider, run }) => {
                const isBest = run?.score != null && run.score === bestScore && bestScore >= 0;
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run?.score != null ? (
                      <span className={`score-pill ${scoreClass(run.score)}`}>
                        {run.score} · {run.band ?? "—"}
                      </span>
                    ) : (
                      <span className="muted">{run ? run.score_status : "Not tested"}</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Cached Latency (median)</td>
              {cols.map(({ provider, run }) => {
                const isBest =
                  run?.latency_median_ms != null && run.latency_median_ms === bestLatency && Number.isFinite(bestLatency);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    <strong>{fmtMs(run?.latency_median_ms)}</strong>
                    {run?.latency_p95_ms != null && (
                      <div className="muted small">p95: {fmtMs(run.latency_p95_ms)}</div>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Uncached Latency</td>
              {cols.map(({ provider, run }) => (
                <td key={provider.key}>
                  {fmtMs(run?.latency_uncached_median_ms)}
                  {run?.latency_pop && <div className="muted small">PoP: {run.latency_pop}</div>}
                </td>
              ))}
            </tr>
            <tr>
              <td>Ads Blocked</td>
              {cols.map(({ provider, run }) => {
                const r = pct(run?.ads_blocked, run?.ads_tested);
                const isBest = r > 0 && r === bestAds;
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.ads_blocked, run.ads_tested)}</strong>
                        <span className="muted small"> ({run.ads_blocked}/{run.ads_tested})</span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Trackers Blocked</td>
              {cols.map(({ provider, run }) => {
                const r = pct(run?.trackers_blocked, run?.trackers_tested);
                const isBest = r > 0 && r === bestTrk;
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.trackers_blocked, run.trackers_tested)}</strong>
                        <span className="muted small"> ({run.trackers_blocked}/{run.trackers_tested})</span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Malware / Phishing</td>
              {cols.map(({ provider, run }) => {
                const r = pct(run?.malware_blocked, run?.malware_tested);
                const isBest = r > 0 && r === bestMal;
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.malware_blocked, run.malware_tested)}</strong>
                        <span className="muted small"> ({run.malware_blocked}/{run.malware_tested})</span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Newly Registered (NRD)</td>
              {cols.map(({ provider, run }) => (
                <td key={provider.key}>
                  {run && run.nrd_tested > 0 ? (
                    <>
                      {fmtPct(run.nrd_blocked, run.nrd_tested)}
                      <span className="muted small"> ({run.nrd_blocked}/{run.nrd_tested})</span>
                    </>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <td>Overblocking (Tier 1 / 2)</td>
              {cols.map(({ provider, run }) => (
                <td key={provider.key}>
                  {run ? (
                    <span className={run.tier1_blocked > 0 ? "text-warn" : "text-good"}>
                      T1: {run.tier1_blocked}/{run.tier1_tested} · T2: {run.tier2_blocked}/{run.tier2_tested}
                    </span>
                  ) : (
                    "—"
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <td>DNSSEC Validation</td>
              {cols.map(({ provider, run }) => (
                <td key={provider.key}>
                  {run?.dnssec_level ? (
                    <span
                      className={`badge ${
                        run.dnssec_level === "pass"
                          ? "badge-good"
                          : run.dnssec_level === "partial"
                            ? "badge-warn"
                            : "badge-bad"
                      }`}
                    >
                      {run.dnssec_level}
                    </span>
                  ) : (
                    "—"
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <td>DoH Endpoint</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  <code className="mono small" style={{ wordBreak: "break-all" }}>
                    {provider.dohUrl}
                  </code>
                  <div>
                    <button
                      className="btn btn-xs"
                      style={{ marginTop: 4 }}
                      onClick={() => copyVal(`doh:${provider.key}`, provider.dohUrl)}
                    >
                      {copied === `doh:${provider.key}` ? "Copied!" : "Copy DoH"}
                    </button>
                  </div>
                </td>
              ))}
            </tr>
            <tr>
              <td>DoT Hostname</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  <code className="mono small">{provider.dot}</code>
                  <div>
                    <button
                      className="btn btn-xs"
                      style={{ marginTop: 4 }}
                      onClick={() => copyVal(`dot:${provider.key}`, provider.dot)}
                    >
                      {copied === `dot:${provider.key}` ? "Copied!" : "Copy DoT"}
                    </button>
                  </div>
                </td>
              ))}
            </tr>
            <tr>
              <td>IPv4 Addresses</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  <span className="mono small">{provider.ips}</span>
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}
