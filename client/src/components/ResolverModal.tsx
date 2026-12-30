import { useEffect, useId, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { hasRealValue } from "../../../shared/providerIps";
import type { Provider, Run } from "../../../shared/types";
import {
  adultCounts,
  correctnessCounts,
  dnssecLabel,
  fmtTime,
  groupHeader,
  leaderboardGroupOf,
  pct,
  phishingCounts,
  protocolPoints,
  providerIps,
  runTrack,
  scoreLabel,
  scoringEra,
  trackLabel,
} from "../format";
import { buildShareUrl } from "../deeplink";
import { CopyLinkButton, RunStatsBlock, ScoreBadge } from "./RunPrimitives";
import { TrendsChart } from "./TrendsChart";

interface ResolverModalProps {
  providerKey: string;
  provider?: Provider;
  latestRun: Run;
  runs: Run[];
  activeSetId: string;
  onClose: () => void;
  onInspectRun: (runId: number) => void;
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const markCopied = () => {
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopied(false);
    }, 1800);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      markCopied();
    } catch {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        markCopied();
      } catch {
        // ignore clipboard error in restricted environments
      }
      document.body.removeChild(ta);
    }
  };

  return (
    <button
      type="button"
      className="btn btn-xs modal-copy-btn"
      aria-label={`Copy ${label}`}
      onClick={() => void handleCopy()}
      style={{ flexShrink: 0 }}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

export function ResolverModal({
  providerKey,
  provider,
  latestRun,
  runs,
  activeSetId,
  onClose,
  onInspectRun,
}: ResolverModalProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const prevFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeBtnRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key === "Tab" && dialogRef.current) {
        const focusable = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusable.length === 0) return;
        const first = focusable[0]!;
        const last = focusable[focusable.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
      prevFocused?.focus();
    };
  }, []);

  const sortedRuns = useMemo(
    () =>
      [...runs]
        .filter((r) => r.provider_key === providerKey)
        .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()),
    [runs, providerKey],
  );

  const dohUrl = provider?.dohUrl || latestRun.doh_url || "";
  const dotHost = provider?.dot || "";
  const { primary: primaryIp, secondary: secondaryIp, primaryIpv6, secondaryIpv6 } = providerIps(provider);
  const groupKey = leaderboardGroupOf(
    provider?.scope ?? latestRun.scope,
    provider?.group ?? (latestRun.is_custom ? "custom" : latestRun.group_name),
  );
  const endpoints = [
    { label: "DoH URL", value: dohUrl },
    { label: "DoT hostname", value: dotHost },
  ].filter((e) => hasRealValue(e.value));
  const ipRows = [
    { label: "IPv4 Primary", value: primaryIp ?? "" },
    { label: "IPv4 Secondary", value: secondaryIp ?? "" },
    { label: "IPv6 Primary", value: primaryIpv6 ?? "" },
    { label: "IPv6 Secondary", value: secondaryIpv6 ?? "" },
  ].filter((e) => hasRealValue(e.value));

  const isOlderSnapshot =
    Boolean(activeSetId) &&
    Boolean(latestRun.sample_set_id) &&
    latestRun.sample_set_id !== activeSetId &&
    !latestRun.sample_set_id.startsWith("browser-live");

  return createPortal(
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={dialogRef} className="modal-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="modal-header">
          <div className="modal-grab" aria-hidden="true" />
          <div className="modal-header-row">
            <div className="modal-title-group">
              <h2 id={titleId} className="modal-title">
                {provider?.label || latestRun.label}
              </h2>
              <div className="chip-row" style={{ marginTop: 4 }}>
                <span className="chip">{groupHeader(groupKey)}</span>
                <span
                  className="chip"
                  title={
                    latestRun.scoring_version >= 5
                      ? "Scoring track for this group (v5). Scores are comparable only within the same track and scoring era."
                      : "Pre-v5 run scored before per-group tracks were introduced."
                  }
                >
                  {latestRun.scoring_version >= 5
                    ? `${trackLabel(runTrack(latestRun))} track`
                    : `Scoring v${latestRun.scoring_version}`}
                </span>
                {provider?.tier && <span className="chip">Tier: {provider.tier}</span>}
                {latestRun.runner_config_version === "browser" && (
                  <span className="chip chip-accent">LOCAL</span>
                )}
                {isOlderSnapshot && <span className="chip chip-amber">Older snapshot</span>}
                <CopyLinkButton
                  getUrl={() => buildShareUrl({ tab: "leaderboard", resolverKey: providerKey })}
                  ariaLabel={`Copy shareable link to ${provider?.label || latestRun.label}`}
                />
              </div>
            </div>

            <button
              ref={closeBtnRef}
              type="button"
              className="btn btn-sm modal-close"
              aria-label="Close resolver details"
              onClick={onClose}
            >
              ×
            </button>
          </div>
        </div>

        <div className="modal-body">
          {/* Resolver description & setup endpoints */}
          {(provider?.note || endpoints.length > 0 || ipRows.length > 0 || latestRun.sample_set_id) && (
            <section className="modal-section" aria-label="Resolver details">
              <h3 className="modal-section-title">Resolver Details</h3>
              {provider?.note && (
                <p className="dim" style={{ margin: "0 0 10px", fontSize: 13 }}>
                  {provider.note}
                </p>
              )}

              {(endpoints.length > 0 || ipRows.length > 0) && (
                <div className="resolver-endpoints">
                  {endpoints.map((ep) => (
                    <div key={ep.label} className="endpoint-item">
                      <span className="endpoint-label">{ep.label}</span>
                      <div className="endpoint-value-row">
                        <code className="endpoint-value">{ep.value}</code>
                        <CopyButton value={ep.value} label={ep.label} />
                      </div>
                    </div>
                  ))}
                  {ipRows.length > 0 && (
                    <div className="endpoint-item">
                      <span className="endpoint-label">IP Addresses</span>
                      {ipRows.map((ip) => (
                        <div key={ip.label} className="endpoint-value-row">
                          <span className="endpoint-value">
                            <span className="dim">{ip.label}: </span>
                            <code>{ip.value}</code>
                          </span>
                          <CopyButton value={ip.value} label={`${ip.label} IP`} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="chip-row" style={{ marginTop: 10, gap: 6 }}>
                <span className="chip chip-bg">Key: {providerKey}</span>
                {provider?.host_group && <span className="chip chip-bg">Host: {provider.host_group}</span>}
                {latestRun.sample_set_id && (
                  <span className="chip chip-bg">Snapshot: {latestRun.sample_set_id}</span>
                )}
                {latestRun.error_rate !== null && (
                  <span className="chip chip-bg">Error rate: {Math.round(latestRun.error_rate * 1000) / 10}%</span>
                )}
              </div>
            </section>
          )}

          {/* Latest run breakdown */}
          <section className="modal-section" aria-label="Latest run breakdown">
            <h3 className="modal-section-title">Latest Run Breakdown</h3>
            <RunStatsBlock run={latestRun} />
          </section>

          {/* History & Trends */}
          <section className="modal-section" aria-label="Resolver history and trends">
            <div className="modal-section-head">
              <h3 className="modal-section-title" style={{ margin: 0 }}>
                History &amp; Trends
              </h3>
              <span className="mono dim" style={{ fontSize: 11 }}>
                {sortedRuns.length} run{sortedRuns.length === 1 ? "" : "s"} recorded
              </span>
            </div>

            <TrendsChart runs={sortedRuns} fixedProviderKey={providerKey} embedded />

            {sortedRuns.length > 0 && (
              <div className="table-wrap modal-history-wrap" style={{ marginTop: 14 }}>
                <table className="data-table modal-history-table" style={{ minWidth: 620 }}>
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Era / Source</th>
                      <th style={{ minWidth: 150 }}>Score</th>
                      <th>Ads / Trk / Mal</th>
                      <th>Latency</th>
                      <th>DNSSEC</th>
                      <th>
                        <span className="sr-only">Inspect</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {sortedRuns.map((r) => {
                      const adsP = pct(r.ads_blocked, r.ads_tested);
                      const trkP = pct(r.trackers_blocked, r.trackers_tested);
                      const malP = pct(r.malware_blocked, r.malware_tested);
                      const src = r.is_baseline
                        ? "Baseline"
                        : r.runner_config_version === "browser"
                          ? "Browser"
                          : "Server";
                      return (
                        <tr key={r.id}>
                          <td className="mono dim mh-when" data-label="When" style={{ fontSize: 11 }}>
                            <span>{fmtTime(r.created_at)}</span>
                            {r.id === latestRun.id && (
                              <span className="chip chip-accent" style={{ marginLeft: 6 }}>
                                LATEST
                              </span>
                            )}
                          </td>
                          <td className="mh-era" data-label="Era / Source">
                            <span className="chip-row">
                              <span className="chip">{scoringEra(r)}</span>
                              <span className="chip chip-bg">{src}</span>
                            </span>
                          </td>
                          <td className="mh-score" data-label="Score">
                            {r.score !== null ? (
                              <ScoreBadge run={r} />
                            ) : (
                              <span className="chip">{scoreLabel(r)}</span>
                            )}
                          </td>
                          <td className="mono mh-rates" data-label="Ads / Trk / Mal" style={{ fontSize: 12 }}>
                            <span>{adsP === null ? "—" : `${adsP}%`}</span>
                            <span className="dim"> / </span>
                            <span>{trkP === null ? "—" : `${trkP}%`}</span>
                            <span className="dim"> / </span>
                            <span>{malP === null ? "—" : `${malP}%`}</span>
                            {(() => {
                              const adult = adultCounts(r);
                              const phish = phishingCounts(r);
                              const correct = correctnessCounts(r);
                              const proto = protocolPoints(r);
                              const parts: string[] = [];
                              if (adult && adult.tested > 0)
                                parts.push(`Adult ${pct(adult.blocked, adult.tested)}% (${adult.blocked}/${adult.tested})`);
                              if (phish && phish.tested > 0)
                                parts.push(`Phish ${pct(phish.blocked, phish.tested)}% (${phish.blocked}/${phish.tested})`);
                              if (correct && correct.tested > 0)
                                parts.push(
                                  `Correct ${pct(correct.blocked, correct.tested)}% (${correct.blocked}/${correct.tested})`,
                                );
                              if (proto !== null) parts.push(`Protocol ${proto}/10`);
                              return parts.length > 0 ? (
                                <div className="dim" style={{ fontSize: 11 }}>
                                  {parts.join(" · ")}
                                </div>
                              ) : null;
                            })()}
                          </td>
                          <td className="mono mh-latency" data-label="Latency" style={{ fontSize: 12 }}>
                            {r.latency_median_ms !== null ? `${r.latency_median_ms} ms` : "—"}
                          </td>
                          <td className="mono mh-dnssec" data-label="DNSSEC" style={{ fontSize: 11 }}>
                            {dnssecLabel(r)}
                          </td>
                          <td className="mh-action" style={{ textAlign: "right" }}>
                            <button
                              type="button"
                              className="btn btn-xs"
                              onClick={() => onInspectRun(r.id)}
                              title="Open full per-domain results in History & Trends"
                            >
                              Detail
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>,
    document.body,
  );
}
