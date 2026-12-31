import { useEffect, useMemo, useRef, useState } from "react";
import { hasRealValue } from "../../../shared/providerIps";
import type { Provider, Run } from "../../../shared/types";
import { buildShareUrl, copyText } from "../deeplink";
import { CopyLinkButton } from "./RunPrimitives";
import {
  activeCompareGroup,
  adultCounts,
  correctnessCounts,
  defaultCompareKeys,
  groupTrackFor,
  groupedProvidersForCompare,
  letterGrade,
  pct as calcPct,
  phishingCounts,
  protocolPoints,
  providerIps,
  runBandLabel,
  scoreColor,
  scoreLabel,
  scoringEra,
  subscoreMaxima,
  topGroupCompareKeys,
  trackLabel,
} from "../format";

function fmtMs(ms: number | null | undefined): string {
  return ms == null ? "—" : `${ms.toFixed(1)} ms`;
}

function fmtPct(blocked: number, tested: number): string {
  const p = calcPct(blocked, tested);
  return p == null ? "—" : `${p}%`;
}

/** Non-color cue for best-in-group cells (tint alone fails color-vision). */
function BestMark() {
  return (
    <span className="cell-best-mark" aria-label="best in its era and track group" title="Best in its era + track group">
      <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" aria-hidden="true" style={{ verticalAlign: "-1px" }}>
        <path d="m8 1.6 1.9 4 4.4.6-3.2 3.1.8 4.4L8 11.6l-3.9 2.1.8-4.4-3.2-3.1 4.4-.6L8 1.6Z" />
      </svg>
      <span className="sr-only"> best in group</span>
    </span>
  );
}

interface CompareViewProps {
  providers: Provider[];
  latestByKey: Map<string, Run>;
  selectedKeys: string[];
  onSelectKeys: (keys: string[]) => void;
}

export function CompareView({
  providers,
  latestByKey,
  selectedKeys,
  onSelectKeys,
}: CompareViewProps) {
  const [copied, setCopied] = useState<string | null>(null);

  const effectiveKeys = useMemo(() => {
    const valid = selectedKeys.filter((k) => providers.some((p) => p.key === k));
    if (valid.length >= 2) return valid.slice(0, 4);
    // No (valid) URL selection: load the top Privacy resolvers by default.
    return defaultCompareKeys(providers, latestByKey);
  }, [selectedKeys, providers, latestByKey]);

  const pickerSections = useMemo(
    () => groupedProvidersForCompare(providers, latestByKey),
    [providers, latestByKey],
  );

  // Active group is derived from the selection: it highlights only while
  // the columns are exactly that group's auto-applied top 2, so manual
  // chip toggles clear (or move) it without extra state to keep in sync.
  const activeGroup = useMemo(
    () => activeCompareGroup(providers, latestByKey, effectiveKeys),
    [providers, latestByKey, effectiveKeys],
  );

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

  const copyTimerRef = useRef<number | null>(null);
  useEffect(() => () => {
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
  }, []);

  const copyVal = async (id: string, text: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopied(id);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopied(null), 1500);
    }
  };

  const pct = (b?: number | null, t?: number | null) => (t && t > 0 && b != null ? b / t : -1);

  // Comparability group per column: scoring era + scoring track. Scores (and
  // the category rates feeding them) are only "best" against columns from
  // the same era and track — a v4 privacy-track 80 and a v5 family-track 80
  // are different formulas measuring different things, so highlighting one
  // over the other misleads. From v5 there are four tracks (privacy, family,
  // threats, unfiltered); pre-v5 Family runs fall in the family bucket here
  // but their era differs, so they still never share a comparability group
  // with v5 family runs.
  const trackOf = (c: (typeof cols)[number]) =>
    groupTrackFor(c.run?.scope ?? c.provider.scope, c.run?.group_name ?? c.provider.group);
  const groupOf = (c: (typeof cols)[number]): string | null =>
    c.run ? `${scoringEra(c.run)}|${trackOf(c)}` : null;
  const eraLabel = (c: (typeof cols)[number]): string =>
    c.run
      ? c.run.scoring_version >= 5
        ? `Scoring ${scoringEra(c.run)} · ${trackLabel(trackOf(c))} track`
        : `Scoring ${scoringEra(c.run)}`
      : "Not tested";

  /**
   * Provider keys holding the best value within their own era+track group.
   * A group needs at least two comparable values before anything is
   * highlighted — a lone column is not "best", it is merely unopposed.
   */
  const bestKeys = (
    value: (c: (typeof cols)[number]) => number | null,
    better: (a: number, b: number) => boolean,
    requirePositiveWinner = false,
  ): Set<string> => {
    const byGroup = new Map<string, Array<{ key: string; v: number }>>();
    for (const c of cols) {
      const g = groupOf(c);
      const v = value(c);
      if (g === null || v === null || !Number.isFinite(v)) continue;
      const list = byGroup.get(g) ?? [];
      list.push({ key: c.provider.key, v });
      byGroup.set(g, list);
    }
    const out = new Set<string>();
    for (const list of byGroup.values()) {
      if (list.length < 2) continue;
      let best = list[0]!.v;
      for (const e of list) if (better(e.v, best)) best = e.v;
      if (requirePositiveWinner && best <= 0) continue;
      for (const e of list) if (e.v === best) out.add(e.key);
    }
    return out;
  };
  const higher = (a: number, b: number) => a > b;
  const bestScoreKeys = bestKeys((c) => c.run?.score ?? null, higher);
  const bestLatencyKeys = bestKeys(
    (c) => (c.run?.latency_unreliable ? null : c.run?.latency_median_ms ?? null),
    (a, b) => a < b,
  );
  const bestAdsKeys = bestKeys((c) => { const r = pct(c.run?.ads_blocked, c.run?.ads_tested); return r >= 0 ? r : null; }, higher, true);
  const bestTrkKeys = bestKeys((c) => { const r = pct(c.run?.trackers_blocked, c.run?.trackers_tested); return r >= 0 ? r : null; }, higher, true);
  const bestMalKeys = bestKeys((c) => { const r = pct(c.run?.malware_blocked, c.run?.malware_tested); return r >= 0 ? r : null; }, higher, true);
  const bestAdultKeys = bestKeys((c) => {
    const counts = c.run ? adultCounts(c.run) : null;
    const r = counts ? pct(counts.blocked, counts.tested) : -1;
    return r >= 0 ? r : null;
  }, higher, true);
  const bestPhishKeys = bestKeys((c) => {
    const counts = c.run ? phishingCounts(c.run) : null;
    const r = counts ? pct(counts.blocked, counts.tested) : -1;
    return r >= 0 ? r : null;
  }, higher, true);
  const bestCorrectKeys = bestKeys((c) => {
    const counts = c.run ? correctnessCounts(c.run) : null;
    const r = counts ? pct(counts.blocked, counts.tested) : -1;
    return r >= 0 ? r : null;
  }, higher, true);

  return (
    <div className="compare-view">
      <div className="card">
        <div className="card-head">
          <div>
            <h2>Side-by-Side Resolver Compare</h2>
            <p className="muted">
              Select a group to compare its top 2 resolvers, or pick 2 to 4 individual resolvers to compare blocking rates, latency, DNSSEC, overblocking, and setup endpoints.
            </p>
          </div>
          <CopyLinkButton
            getUrl={() => buildShareUrl({ tab: "compare", compareKeys: effectiveKeys })}
            ariaLabel="Copy shareable link to this comparison"
          />
        </div>

        {pickerSections.map((section) => {
          const isActiveGroup = activeGroup === section.key;
          const topScore = section.providers.reduce<number | null>((best, p) => {
            const score = latestByKey.get(p.key)?.score;
            return score != null && (best === null || score > best) ? score : best;
          }, null);
          return (
          <div key={section.key} className="compare-picker-group">
            <h3 className="compare-picker-group-title">
              <button
                type="button"
                aria-pressed={isActiveGroup}
                aria-label={`Compare the top 2 ${section.header} resolvers`}
                className={`compare-group-heading ${isActiveGroup ? "compare-group-heading-active" : ""}`}
                onClick={() => onSelectKeys(topGroupCompareKeys(providers, latestByKey, section.key))}
                title={`Compare the top 2 ${section.header} resolvers`}
              >
                <span className="compare-group-heading-main">
                  <span className="compare-group-heading-name">{section.header}</span>
                  <span className="compare-group-heading-meta">
                    {section.providers.length} resolver{section.providers.length === 1 ? "" : "s"}
                    {topScore != null && <> · top score {topScore}</>}
                  </span>
                </span>
                <span className="compare-group-heading-action" aria-hidden="true">
                  {isActiveGroup ? (
                    <>
                      <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="M3 8.5 6.5 12 13 4.5" />
                      </svg>
                      <span>Comparing top 2</span>
                    </>
                  ) : (
                    <>Compare top 2 <span className="compare-group-heading-chevron">›</span></>
                  )}
                </span>
              </button>
            </h3>
            <div className="compare-picker" role="group" aria-label={`${section.header} resolvers to compare (pick 2 to 4)`}>
              {section.providers.map((p) => {
                const active = effectiveKeys.includes(p.key);
                const score = latestByKey.get(p.key)?.score;
                return (
                  <button
                    key={p.key}
                    type="button"
                    aria-pressed={active}
                    aria-label={`${active ? "Remove" : "Add"} ${p.label} ${active ? "from" : "to"} comparison`}
                    className={`chip ${active ? "chip-active" : ""}`}
                    onClick={() => toggleKey(p.key)}
                    title={active ? "Remove from comparison" : "Add to comparison (max 4)"}
                  >
                    <span className="chip-label">{p.label}</span>{score != null && <span className="chip-score">{score}</span>}
                  </button>
                );
              })}
            </div>
          </div>
          );
        })}
      </div>

      <p className="compare-scroll-hint" aria-hidden="true">Swipe sideways to see all resolvers →</p>
      <div
        className="card table-wrap compare-table-wrap"
        tabIndex={0}
        role="region"
        aria-label="Resolver comparison table, scrollable"
      >
        <table className="data-table compare-table">
          <thead>
            <tr>
              <th scope="col" className="compare-metric-head">Metric</th>
              {cols.map((col) => (
                <th scope="col" key={col.provider.key} className="compare-provider-head">
                  <div className="compare-col-head">
                    <strong>{col.provider.label}</strong>
                    <span className="muted small">{eraLabel(col)}</span>
                    <span
                      className="badge"
                      title={
                        col.provider.scope === "Family"
                          ? col.run && col.run.scoring_version >= 5
                            ? "Family scope: blocks adult content, scored on the family track (adult content 25 of 100)"
                            : "Family scope: also blocks adult content; this pre-v5 run was scored on the privacy-track formula"
                          : col.provider.scope === "Control"
                            ? "Unfiltered resolver (no blocking); scored on the unfiltered track from v5"
                            : undefined
                      }
                    >
                      {col.provider.scope === "Family"
                        ? "Family (adult-content)"
                        : col.provider.scope === "Control"
                          ? "Unfiltered"
                          : col.provider.scope}
                    </span>
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            <tr className="compare-section-row"><th scope="rowgroup" colSpan={cols.length + 1}><span className="compare-section-label">Score &amp; latency</span></th></tr>
            <tr>
              <td><strong>Overall Score</strong></td>
              {cols.map(({ provider, run }) => {
                const isBest = bestScoreKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run?.score != null ? (
                      <>
                      <span className="score-pill compare-score-pill" style={{ color: scoreColor(run.score), borderColor: scoreColor(run.score) }}>
                        <span className="compare-score-num">{run.score}</span>
                        <span>{letterGrade(run.score)} · {runBandLabel(run) ?? "—"}</span>
                      </span>
                      {isBest && <BestMark />}
                      </>
                    ) : (
                      <span className="muted">{run ? scoreLabel(run) : "Not tested"}</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Cached Latency (median)</td>
              {cols.map(({ provider, run }) => {
                const isBest = bestLatencyKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    <strong>{fmtMs(run?.latency_median_ms)}</strong>
                    {run?.latency_p95_ms != null && (
                      <div className="muted small">p95: {fmtMs(run.latency_p95_ms)}</div>
                    )}
                    {isBest && <BestMark />}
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
            <tr className="compare-section-row"><th scope="rowgroup" colSpan={cols.length + 1}><span className="compare-section-label">Blocking</span></th></tr>
            <tr>
              <td>Ads Blocked</td>
              {cols.map(({ provider, run }) => {
                const isBest = bestAdsKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.ads_blocked, run.ads_tested)}</strong>{isBest && <BestMark />}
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
                const isBest = bestTrkKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.trackers_blocked, run.trackers_tested)}</strong>{isBest && <BestMark />}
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
              <td>Malware</td>
              {cols.map(({ provider, run }) => {
                const isBest = bestMalKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {run ? (
                      <>
                        <strong>{fmtPct(run.malware_blocked, run.malware_tested)}</strong>{isBest && <BestMark />}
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
              <td>Phishing Blocked</td>
              {cols.map(({ provider, run }) => {
                const counts = run ? phishingCounts(run) : null;
                const isBest = bestPhishKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {counts && counts.tested > 0 ? (
                      <>
                        <strong>{fmtPct(counts.blocked, counts.tested)}</strong>{isBest && <BestMark />}
                        <span className="muted small"> ({counts.blocked}/{counts.tested})</span>
                      </>
                    ) : (
                      <span className="muted">{run && run.scoring_version < 5 ? "in malware (pre-v5)" : "—"}</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Adult Content Blocked</td>
              {cols.map(({ provider, run }) => {
                const counts = run ? adultCounts(run) : null;
                const isBest = bestAdultKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {counts && counts.tested > 0 ? (
                      <>
                        <strong>{fmtPct(counts.blocked, counts.tested)}</strong>{isBest && <BestMark />}
                        <span className="muted small"> ({counts.blocked}/{counts.tested})</span>
                      </>
                    ) : (
                      <span className="muted">{run && run.scoring_version < 5 ? "not scored (pre-v5)" : "—"}</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr className="compare-section-row"><th scope="rowgroup" colSpan={cols.length + 1}><span className="compare-section-label">Quality</span></th></tr>
            <tr>
              <td>Correctness Passed</td>
              {cols.map(({ provider, run }) => {
                const counts = run ? correctnessCounts(run) : null;
                const isBest = bestCorrectKeys.has(provider.key);
                return (
                  <td key={provider.key} className={isBest ? "cell-best" : ""}>
                    {counts && counts.tested > 0 ? (
                      <>
                        <strong>{fmtPct(counts.blocked, counts.tested)}</strong>{isBest && <BestMark />}
                        <span className="muted small"> ({counts.blocked}/{counts.tested})</span>
                      </>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Protocol Support</td>
              {cols.map(({ provider, run }) => {
                const proto = run ? protocolPoints(run) : null;
                return (
                  <td key={provider.key}>
                    {proto !== null ? (
                      <>
                        {proto}/10
                        <span className="muted small"> (DoH 5 + DoT 5; ECS/DoQ not measured)</span>
                      </>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <td>Sub-scores (Security / Privacy / Performance)</td>
              {cols.map(({ provider, run }) => {
                if (!run) return <td key={provider.key}>—</td>;
                const max = subscoreMaxima(run);
                const part = (v: number | null, m: number | null) =>
                  m === null ? "n/a" : `${v ?? "—"}/${m}`;
                return (
                  <td key={provider.key}>
                    {part(run.security_score, max.security)} / {part(run.privacy_score, max.privacy)} /{" "}
                    {part(run.performance_score, max.performance)}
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
            <tr className="compare-section-row"><th scope="rowgroup" colSpan={cols.length + 1}><span className="compare-section-label">Setup endpoints</span></th></tr>
            <tr>
              <td>DoH Endpoint</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  {hasRealValue(provider.dohUrl) ? (
                    <>
                      <code className="mono small" style={{ wordBreak: "break-all" }}>
                        {provider.dohUrl}
                      </code>
                      <div>
                        <button
                          type="button"
                          className="btn btn-xs"
                          style={{ marginTop: 4 }}
                          onClick={() => copyVal(`doh:${provider.key}`, provider.dohUrl)}
                        >
                          {copied === `doh:${provider.key}` ? "Copied!" : "Copy DoH"}
                        </button>
                      </div>
                    </>
                  ) : (
                    <span className="mono small">—</span>
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <td>DoT Hostname</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  {hasRealValue(provider.dot) ? (
                    <>
                      <code className="mono small" style={{ overflowWrap: "anywhere" }}>{provider.dot}</code>
                      <div>
                        <button
                          type="button"
                          className="btn btn-xs"
                          style={{ marginTop: 4 }}
                          onClick={() => copyVal(`dot:${provider.key}`, provider.dot)}
                        >
                          {copied === `dot:${provider.key}` ? "Copied!" : "Copy DoT"}
                        </button>
                      </div>
                    </>
                  ) : (
                    <span className="mono small">—</span>
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <td>IP Addresses</td>
              {cols.map(({ provider }) => (
                <td key={provider.key}>
                  {(() => {
                    const { primary, secondary, primaryIpv6, secondaryIpv6 } = providerIps(provider);
                    const rows = [
                      { label: "IPv4 Primary", value: primary },
                      { label: "IPv4 Secondary", value: secondary },
                      { label: "IPv6 Primary", value: primaryIpv6 },
                      { label: "IPv6 Secondary", value: secondaryIpv6 },
                    ].filter((r) => r.value);
                    if (rows.length === 0) return <span className="mono small">—</span>;
                    return rows.map((r) => (
                      <div key={r.label} className="compare-ip-row">
                        <span className="mono small">
                          {r.label}: {r.value}
                        </span>
                        <button
                          type="button"
                          className="btn btn-xs"
                          aria-label={`Copy ${r.label} IP for ${provider.label}`}
                          onClick={() => copyVal(`ip:${provider.key}:${r.label}`, r.value!)}
                        >
                          {copied === `ip:${provider.key}:${r.label}` ? "Copied!" : "Copy"}
                        </button>
                      </div>
                    ));
                  })()}
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}
