import { useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { CustomDnsTestResult, Run, RunDetail } from "../../../shared/types";
import { api, isStaticMode, subscribeStaticMode } from "../api";
import { saveRunLocally } from "../browserRunner";
import {
  runCurrentDnsBlockingTest,
  runCurrentDnsSecurityChecks,
  runIpAndLeakTest,
  type CurrentDnsBlockingReport,
  type CurrentDnsSecurityReport,
  type DnsLeakReport,
} from "../myDnsTest";
import { ScoreBar } from "./RunPrimitives";
import {
  computeScore,
  scoredErrorRate,
  SCORE_GATES_QUICK,
  SCORING_VERSION,
  type DnssecProbeCounts,
} from "../../../shared/scoring";

interface MyDnsViewProps {
  onSaveAndBenchmarkDoh: (label: string, dohUrl: string) => void;
  onSavedRun: () => void;
}

export function MyDnsView({ onSaveAndBenchmarkDoh, onSavedRun }: MyDnsViewProps) {
  const [runningAll, setRunningAll] = useState(false);
  const [blockProgress, setBlockProgress] = useState<{ done: number; total: number } | null>(null);
  const [leakReport, setLeakReport] = useState<DnsLeakReport | null>(null);
  const [securityReport, setSecurityReport] = useState<CurrentDnsSecurityReport | null>(null);
  const [blockingReport, setBlockingReport] = useState<CurrentDnsBlockingReport | null>(null);
  const [showBlockingDetails, setShowBlockingDetails] = useState(false);

  const [customAddr, setCustomAddr] = useState("");
  const [customLabel, setCustomLabel] = useState("");
  const [showCustomDetails, setShowCustomDetails] = useState(false);
  const [staticMode, setStaticMode] = useState(() => isStaticMode());

  const mountedRef = useRef(true);
  const runTokenRef = useRef(0);
  useEffect(() => {
    mountedRef.current = true;
    const unsub = subscribeStaticMode(() => setStaticMode(isStaticMode()));
    return () => {
      mountedRef.current = false;
      runTokenRef.current++;
      unsub();
    };
  }, []);

  const customTestMut = useMutation({
    mutationFn: () => api.testCustomDns({ address: customAddr.trim(), label: customLabel.trim() || undefined }),
  });

  const runFullCurrentDnsCheck = async () => {
    const token = ++runTokenRef.current;
    const isAlive = () => mountedRef.current && runTokenRef.current === token;
    setRunningAll(true);
    setBlockProgress(null);
    try {
      const leak = await runIpAndLeakTest();
      if (!isAlive()) return;
      setLeakReport(leak);
      const sec = await runCurrentDnsSecurityChecks(leak);
      if (!isAlive()) return;
      setSecurityReport(sec);
      const blk = await runCurrentDnsBlockingTest((done, total) => {
        if (isAlive()) setBlockProgress({ done, total });
      });
      if (!isAlive()) return;
      setBlockingReport(blk);
    } finally {
      if (isAlive()) setRunningAll(false);
    }
  };

  const runLeakOnly = async () => {
    const token = ++runTokenRef.current;
    const isAlive = () => mountedRef.current && runTokenRef.current === token;
    setRunningAll(true);
    try {
      const leak = await runIpAndLeakTest();
      if (!isAlive()) return;
      setLeakReport(leak);
      const sec = await runCurrentDnsSecurityChecks(leak);
      if (!isAlive()) return;
      setSecurityReport(sec);
    } finally {
      if (isAlive()) setRunningAll(false);
    }
  };

  const customResult: CustomDnsTestResult | undefined = customTestMut.data;
  const trimmedCustom = customAddr.trim();
  const normalizedCustomDoh = /^https:\/\//i.test(trimmedCustom)
    ? trimmedCustom
    : !/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmedCustom) && /^[^/\s]+\.[a-z]{2,}\/\S+$/i.test(trimmedCustom)
      ? `https://${trimmedCustom}`
      : null;
  const isCustomDoh = normalizedCustomDoh !== null;

  return (
    <div className="stack-lg">
      {/* Hero action panel for testing the user's current OS/browser DNS */}
      <section aria-label="Test your current DNS" className="panel">
        <div className="panel-header">
          <h2>
            Test your current DNS &amp; DNS leak check
            <span className="section-sub">tests whatever resolver your device/browser is actively using right now</span>
          </h2>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={runningAll}
              onClick={() => void runFullCurrentDnsCheck()}
            >
              {runningAll ? "Testing your DNS…" : "Test my current DNS"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={runningAll}
              onClick={() => void runLeakOnly()}
            >
              DNS leak &amp; DNSSEC only
            </button>
          </div>
        </div>
        <p className="dim" style={{ margin: 0 }}>
          Detects your public IPv4/IPv6 addresses, runs a 6-probe DNS leak test to identify every recursive DNS resolver
          answering for your browser (ISP, ASN, country), checks DNSSEC signature validation on your active DNS, and
          measures ad/tracker/malware blocking directly through your current resolver (Pi-hole, AdGuard Home, NextDNS,
          VPN, or ISP DNS). Disclosure: this test contacts <strong>ipleak.net</strong>, which will see your public IP
          address and the DNS resolver addresses that answer for your browser.
        </p>

        {runningAll && blockProgress && (
          <div style={{ marginTop: 12 }}>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{
                  width: `${Math.round((blockProgress.done / Math.max(1, blockProgress.total)) * 100)}%`,
                  background: "var(--accent)",
                }}
              />
            </div>
            <div className="mono dim" style={{ fontSize: 11, marginTop: 4 }}>
              Probing your current DNS… {blockProgress.done}/{blockProgress.total} domains
            </div>
          </div>
        )}
      </section>

      {/* Public IP & DNS Leak Test Results */}
      {leakReport && (
        <section aria-label="DNS leak test results" className="panel">
          <div className="panel-header">
            <h2>
              DNS leak test &amp; public IP
              <span className="section-sub">6 unique-subdomain probes</span>
            </h2>
            <span
              className={`chip ${
                leakReport.verdict === "clean"
                  ? "chip-accent"
                  : leakReport.verdict === "leak_risk"
                    ? "chip-red"
                    : "chip-amber"
              }`}
            >
              {leakReport.verdict === "clean"
                ? "NO LEAK DETECTED"
                : leakReport.verdict === "leak_risk"
                  ? "POTENTIAL DNS LEAK"
                  : leakReport.verdict === "multi"
                    ? "MULTI-REGION RESOLVERS"
                    : "UNCONFIRMED"}
            </span>
          </div>

          <div
            className={`banner ${
              leakReport.verdict === "leak_risk" ? "banner-red" : leakReport.verdict === "clean" ? "" : "banner-amber"
            }`}
          >
            <span>{leakReport.verdictText}</span>
          </div>

          <div className="kpi-grid">
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">Your IPv4</div>
              <div className="kpi-value" style={{ fontSize: 16 }}>
                {leakReport.ipv4?.ip ?? "Not detected"}
              </div>
              <div className="kpi-sub">
                {leakReport.ipv4
                  ? `${leakReport.ipv4.isp}${leakReport.ipv4.asn ? ` (AS${leakReport.ipv4.asn})` : ""} · ${leakReport.ipv4.country}`
                  : "—"}
              </div>
            </div>
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">Your IPv6</div>
              <div className="kpi-value" style={{ fontSize: 16 }}>
                {leakReport.ipv6?.ip ?? "IPv4 only"}
              </div>
              <div className="kpi-sub">
                {leakReport.ipv6 ? `${leakReport.ipv6.isp} · ${leakReport.ipv6.country}` : "No IPv6 connectivity detected"}
              </div>
            </div>
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">Detected DNS Servers</div>
              <div className="kpi-value">{leakReport.resolvers.length}</div>
              <div className="kpi-sub">
                {leakReport.uniqueIsps.length > 0 ? leakReport.uniqueIsps.join(", ") : "None detected"}
              </div>
            </div>
          </div>

          {leakReport.resolvers.length > 0 && (
            <div className="table-wrap">
              <table className="data-table" style={{ minWidth: 580 }}>
                <thead>
                  <tr>
                    <th>Resolver IP</th>
                    <th>ISP / Organization</th>
                    <th>ASN</th>
                    <th>Country</th>
                    <th>Probes Seen</th>
                  </tr>
                </thead>
                <tbody className="mono" style={{ fontSize: 12 }}>
                  {leakReport.resolvers.map((r) => (
                    <tr key={r.ip}>
                      <td style={{ fontWeight: 600 }}>
                        {r.ip} {r.isIpv6 && <span className="chip">IPv6</span>}
                      </td>
                      <td style={{ fontFamily: "var(--font-sans)" }}>{r.isp}</td>
                      <td className="dim">{r.asn ? `AS${r.asn}` : "—"}</td>
                      <td>
                        {r.country}
                        {r.city ? ` · ${r.city}` : ""}
                      </td>
                      <td>{r.hits}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* dnscheck.tools-style DNS Security Checks */}
      {securityReport && (
        <section aria-label="Current DNS security checks" className="panel">
          <div className="panel-header">
            <h2>
              DNS security checks
              <span className="section-sub">DNSSEC validation &amp; IPv6 readiness on your active DNS</span>
            </h2>
            <span
              className={`chip ${
                securityReport.dnssecStatus === "pass"
                  ? "chip-accent"
                  : securityReport.dnssecStatus === "fail"
                    ? "chip-red"
                    : "chip-amber"
              }`}
            >
              DNSSEC {securityReport.dnssecStatus.toUpperCase()}
            </span>
          </div>
          <p className="dim" style={{ margin: "0 0 12px" }}>
            {securityReport.dnssecSummary}
          </p>
          <div className="table-wrap">
            <table className="data-table" style={{ minWidth: 460 }}>
              <thead>
                <tr>
                  <th>Test domain</th>
                  <th>Expected (DNSSEC-validating)</th>
                  <th>Your DNS result</th>
                </tr>
              </thead>
              <tbody className="mono" style={{ fontSize: 12 }}>
                {securityReport.dnssecChecks.map((c) => {
                  const ok =
                    (c.expected === "resolve" && c.outcome === "resolved") ||
                    (c.expected === "fail" && c.outcome === "failed");
                  return (
                    <tr key={c.domain}>
                      <td>{c.domain}</td>
                      <td className="dim">{c.expected === "resolve" ? "Should resolve (valid sig)" : "Should fail (bad sig)"}</td>
                      <td>
                        <span className={`chip ${ok ? "chip-accent" : "chip-red"}`}>
                          {c.outcome.toUpperCase()}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Current DNS Blocking Report */}
      {blockingReport && (
        <section aria-label="Current DNS blocking report" className="panel">
          <div className="panel-header">
            <h2>
              Your current DNS blocking score
              <span className="section-sub">
                {blockingReport.medianMs !== null ? `control median ${blockingReport.medianMs} ms · ` : ""}
                measured through your active OS/browser DNS
              </span>
            </h2>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  // Single shared v4 formula with quick-test sample gates
                  // (previously this view used its own 35/25/25 weights that
                  // were not comparable to leaderboard scores). DNSSEC credit
                  // comes from the actual probe counts, smoothed.
                  const checks = securityReport?.dnssecChecks ?? [];
                  // Mirror the server suite: transport errors are excluded
                  // from DNSSEC denominators (only answered probes count).
                  // The browser probe cannot distinguish a transport error
                  // from a resolver failure per-probe (outcome is just
                  // resolved/failed), so the transport-error signature is
                  // "no signed control resolved at all": then DNSSEC is
                  // unmeasured (null -> renormalized, partial) instead of
                  // zero credit plus free invalid-rejection credit for
                  // probes that may never have reached a resolver. Once at
                  // least one signed control resolves, connectivity is
                  // proven and remaining failures count as answers.
                  const validPassed = checks.filter(
                    (c) => c.expected === "resolve" && c.outcome === "resolved",
                  ).length;
                  const dnssecProbes: DnssecProbeCounts | null =
                    checks.length > 0 && validPassed > 0
                      ? {
                          validPassed,
                          validTotal: checks.filter((c) => c.expected === "resolve").length,
                          invalidPassed: checks.filter((c) => c.expected === "fail" && c.outcome === "failed").length,
                          invalidTotal: checks.filter((c) => c.expected === "fail").length,
                        }
                      : null;
                  // Real error rate over the scored categories: probes that
                  // ran into the 2800 ms probe timeout (myDnsTest) are
                  // transport errors, not observed blocks — a dead network
                  // must read as unreliable, not as perfect blocking (the
                  // old hardcoded 0 did exactly that). Fast failures
                  // (NXDOMAIN/sinkhole/refused) remain blocked observations.
                  const PROBE_TIMEOUT_MS = 2800;
                  const isTimeout = (ms: number) => ms >= PROBE_TIMEOUT_MS - 50;
                  const cleanCat = (cat: "ads" | "trackers" | "malware" | "overblock") => {
                    const list = blockingReport.entries.filter((e) => e.category === cat);
                    const errors = list.filter((e) => isTimeout(e.ms)).length;
                    const answered = list.filter((e) => !isTimeout(e.ms));
                    const blocked = answered.filter((e) => e.status === "blocked").length;
                    return { blocked, tested: answered.length, errors, total: list.length };
                  };
                  const adsClean = cleanCat("ads");
                  const trackersClean = cleanCat("trackers");
                  const malwareClean = cleanCat("malware");
                  const overblockClean = cleanCat("overblock");
                  const errorRate = scoredErrorRate([
                    { errors: adsClean.errors, total: adsClean.total },
                    { errors: trackersClean.errors, total: trackersClean.total },
                    { errors: malwareClean.errors, total: malwareClean.total },
                    { errors: overblockClean.errors, total: overblockClean.total },
                  ]);
                  const scored = computeScore({
                    isControl: false,
                    track: "privacy",
                    scope: "All-in-One",
                    malwareBlocked: malwareClean.blocked,
                    malwareTested: malwareClean.tested,
                    adsBlocked: adsClean.blocked,
                    adsTested: adsClean.tested,
                    trackersBlocked: trackersClean.blocked,
                    trackersTested: trackersClean.tested,
                    nrdBlocked: 0,
                    nrdTested: 0,
                    tier1Blocked: overblockClean.blocked,
                    tier2Blocked: 0,
                    overblockTested: overblockClean.tested,
                    dnssecProbes,
                    dnssecPoints: null,
                    errorRate,
                    gates: SCORE_GATES_QUICK,
                  });
                  const score = scored.score;
                  const band = scored.band;
                  const resolverName = leakReport?.uniqueIsps[0] ? `My Current DNS (${leakReport.uniqueIsps[0]})` : "My Current DNS";
                  const run: Run = {
                    id: Date.now(),
                    provider_key: "custom:my-current-dns",
                    label: resolverName,
                    group_name: "custom",
                    doh_url: leakReport?.resolvers[0]?.ip ? `current-dns://${leakReport.resolvers[0].ip}` : "current-dns://active",
                    is_custom: true,
                    is_baseline: false,
                    latency_median_ms: blockingReport.medianMs,
                    latency_min_ms: blockingReport.medianMs,
                    latency_p95_ms: null,
                    latency_uncached_median_ms: null,
                    latency_unreliable: 0,
                    latency_note: null,
                    latency_uncached_p95_ms: null,
                    latency_connect_ms: null,
                    latency_p90_ms: null,
                    latency_warm_median_ms: null,
                    latency_pop: leakReport?.resolvers[0]?.country ?? null,
                    latency_probe_failures: 0,
                    ads_blocked: adsClean.blocked,
                    ads_tested: adsClean.tested,
                    trackers_blocked: trackersClean.blocked,
                    trackers_tested: trackersClean.tested,
                    malware_blocked: malwareClean.blocked,
                    malware_tested: malwareClean.tested,
                    nrd_blocked: 0,
                    nrd_tested: 0,
                    tier1_blocked: overblockClean.blocked,
                    tier1_tested: overblockClean.tested,
                    tier2_blocked: 0,
                    tier2_tested: 0,
                    tier1_errors: overblockClean.errors,
                    tier2_errors: 0,
                    churn_note:
                      "Measured directly through your active OS/browser DNS." +
                      (scored.flags.length > 0 ? ` Scoring flags: ${scored.flags.join(", ")}.` : ""),
                    dnssec_pass:
                      securityReport == null || securityReport.dnssecStatus === "unknown"
                        ? null
                        : securityReport.dnssecStatus === "pass",
                    dnssec_level:
                      securityReport?.dnssecStatus === "pass"
                        ? "pass"
                        : dnssecProbes &&
                            dnssecProbes.validPassed === dnssecProbes.validTotal &&
                            dnssecProbes.invalidPassed > 0
                          ? "partial"
                          : securityReport?.dnssecStatus === "fail"
                            ? "fail"
                            : null,
                    scoring_version: SCORING_VERSION,
                    runner_config_version: "browser",
                    throttle_retries: 0,
                    cname_blocked: null,
                    cname_tested: null,
                    error_rate: Math.round(errorRate * 10000) / 10000,
                    score,
                    security_score: scored.security,
                    privacy_score: scored.privacy,
                    performance_score: scored.performance,
                    band,
                    scope: "All-in-One",
                    score_status: scored.status,
                    score_flags: scored.flags,
                    degraded: scored.degraded,
                    custom_blocked: null,
                    custom_tested: null,
                    sample_date: new Date().toISOString().slice(0, 10),
                    sample_set_id: "browser-live",
                    status: scored.status === "unreliable" ? "unreliable" : "complete",
                    error: null,
                    created_at: new Date().toISOString(),
                  };
                  const detail: RunDetail = {
                    ads: blockingReport.entries.filter((e) => e.category === "ads").map((e) => ({ domain: e.domain, status: e.status })),
                    trackers: blockingReport.entries.filter((e) => e.category === "trackers").map((e) => ({ domain: e.domain, status: e.status })),
                    malware: blockingReport.entries.filter((e) => e.category === "malware").map((e) => ({ domain: e.domain, status: e.status })),
                    malware_phish: [],
                    malware_c2: [],
                    nrd: [],
                    custom: [],
                    overblock1: blockingReport.entries.filter((e) => e.category === "overblock").map((e) => ({ domain: e.domain, status: e.status })),
                    overblock2: [],
                    cname: [],
                    dnssec: (securityReport?.dnssecChecks ?? []).map((c) => ({ domain: c.domain, status: c.outcome })),
                    aaaa: [],
                  };
                  saveRunLocally(run, detail);
                  onSavedRun();
                }}
              >
                Save to Leaderboard
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowBlockingDetails((v) => !v)}
              >
                {showBlockingDetails ? "Hide domains" : "Inspect domains"}
              </button>
            </div>
          </div>

          <div className="stats-grid-4">
            <ScoreBar label="Ads blocked" blocked={blockingReport.adsBlocked} tested={blockingReport.adsTested} />
            <ScoreBar
              label="Trackers blocked"
              blocked={blockingReport.trackersBlocked}
              tested={blockingReport.trackersTested}
            />
            <ScoreBar
              label="Malware test domains"
              blocked={blockingReport.malwareBlocked}
              tested={blockingReport.malwareTested}
            />
            <ScoreBar
              label="Overblocked (false +)"
              blocked={blockingReport.overblockBlocked}
              tested={blockingReport.overblockTested}
            />
          </div>

          {showBlockingDetails && (
            <div className="detail-grid">
              {(["ads", "trackers", "malware", "overblock"] as const).map((cat) => (
                <div key={cat}>
                  <div className="mono dim" style={{ fontSize: 11, textTransform: "uppercase" }}>
                    {cat}
                  </div>
                  <ul className="detail-list">
                    {blockingReport.entries
                      .filter((e) => e.category === cat)
                      .map((e) => (
                        <li key={e.domain}>
                          <span>{e.domain}</span>
                          <span style={{ color: e.status === "blocked" ? "var(--accent)" : "var(--dim)" }}>
                            {e.status}
                          </span>
                        </li>
                      ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Custom DNS Quick Tester (DoH, DoT, or Plain IP) */}
      <section aria-label="Test a custom DNS server" className="panel">
        <div className="panel-header">
          <h2>
            Test a custom DNS server
            <span className="section-sub">
              {staticMode
                ? "HTTPS DoH URLs in browser · DoT / Plain IP require local server"
                : "DoH URL (https://…) · DoT (tls://host) · Plain IP (1.1.1.1)"}
            </span>
          </h2>
        </div>
        <p className="dim" style={{ margin: "0 0 12px" }}>
          {staticMode ? (
            <>
              Enter any CORS-friendly DNS-over-HTTPS URL (e.g. <code>https://dns.nextdns.io/abc123</code> or{" "}
              <code>https://dns.quad9.net/dns-query</code>) to run an instant blocking, DNSSEC, and latency check.{" "}
              <span className="mono" style={{ fontSize: 12 }}>
                Plain IP (port 53) and DoT (port 853) require running the local server (<code>bun run start</code>).
              </span>
            </>
          ) : (
            <>
              Enter any public DNS server — a DoH endpoint (<code>https://dns.nextdns.io/abc123</code>), a DoT
              hostname (<code>tls://dns.quad9.net</code>), or a plain DNS IP (<code>9.9.9.9</code>) — to run an instant
              blocking, DNSSEC, and latency check.
            </>
          )}
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (customAddr.trim()) customTestMut.mutate();
          }}
          className="form-grid"
        >
          <div>
            <label htmlFor="my-custom-label" className="field-label">
              Label (optional)
            </label>
            <input
              id="my-custom-label"
              className="input"
              style={{ width: "100%" }}
              maxLength={80}
              value={customLabel}
              onChange={(e) => setCustomLabel(e.target.value)}
              placeholder="My DNS server"
            />
          </div>
          <div>
            <label htmlFor="my-custom-addr" className="field-label">
              {staticMode ? "DoH URL (https://…)" : "DNS Address (DoH URL, DoT hostname, or IP)"}
            </label>
            <input
              id="my-custom-addr"
              className="input mono"
              style={{ width: "100%" }}
              maxLength={500}
              required
              value={customAddr}
              onChange={(e) => setCustomAddr(e.target.value)}
              placeholder={
                staticMode
                  ? "https://dns.nextdns.io/abc123"
                  : "https://dns.nextdns.io/abc123  or  tls://dns.quad9.net  or  9.9.9.9"
              }
            />
          </div>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!customAddr.trim() || customTestMut.isPending}
          >
            {customTestMut.isPending ? "Testing…" : "Test custom DNS"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!isCustomDoh || !customAddr.trim()}
            title="Save DoH endpoint and enqueue full benchmark"
            onClick={() => {
              if (!normalizedCustomDoh) return;
              let host = normalizedCustomDoh;
              try {
                host = new URL(normalizedCustomDoh).hostname || normalizedCustomDoh;
              } catch {
                return;
              }
              onSaveAndBenchmarkDoh(customLabel.trim() || host, normalizedCustomDoh);
            }}
          >
            Save &amp; full run
          </button>
        </form>

        {customTestMut.isError && (
          <div className="banner banner-red" style={{ marginTop: 12 }} role="alert">
            {customTestMut.error instanceof Error ? customTestMut.error.message : String(customTestMut.error)}
          </div>
        )}

        {customResult && (
          <div style={{ marginTop: 16 }} className="stack-sm">
            {!customResult.reachable ? (
              <div className="banner banner-red" role="alert">
                <span>
                  <strong>{customResult.target}</strong> ({customResult.protocol.toUpperCase()}):{" "}
                  {customResult.error || "Unreachable"}
                </span>
              </div>
            ) : (
              <>
                <div className="chip-row" style={{ gap: 8 }}>
                  <span className="chip chip-accent">REACHABLE</span>
                  <span className="chip">{customResult.protocol.toUpperCase()}</span>
                  <span className="chip chip-bg">{customResult.target}</span>
                  {customResult.latency_median_ms !== null && (
                    <span className="chip chip-bg">Median {customResult.latency_median_ms} ms</span>
                  )}
                  <span className="chip chip-bg">DNSSEC {customResult.dnssec_level.toUpperCase()}</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowCustomDetails((v) => !v)}
                  >
                    {showCustomDetails ? "Hide domains" : "Inspect domains"}
                  </button>
                </div>
                <div className="stats-grid-4">
                  <ScoreBar label="Ads" blocked={customResult.ads_blocked} tested={customResult.ads_tested} />
                  <ScoreBar
                    label="Trackers"
                    blocked={customResult.trackers_blocked}
                    tested={customResult.trackers_tested}
                  />
                  <ScoreBar
                    label="Overblocked (false +)"
                    blocked={customResult.overblock_blocked}
                    tested={customResult.overblock_tested}
                  />
                  <div>
                    <div className="dim" style={{ fontSize: 12 }}>
                      DNSSEC
                    </div>
                    <div className="mono" style={{ fontSize: 16, fontWeight: 700, marginTop: 2 }}>
                      {customResult.dnssec_level.toUpperCase()}
                    </div>
                  </div>
                </div>
                {showCustomDetails && (
                  <div className="detail-grid">
                    {["ads", "trackers", "overblock", "dnssec"].map((cat) => {
                      const list = customResult.details.filter((d) => d.category === cat);
                      if (list.length === 0) return null;
                      return (
                        <div key={cat}>
                          <div className="mono dim" style={{ fontSize: 11, textTransform: "uppercase" }}>
                            {cat}
                          </div>
                          <ul className="detail-list">
                            {list.map((d) => (
                              <li key={d.domain}>
                                <span>{d.domain}</span>
                                <span
                                  style={{
                                    color:
                                      d.status === "blocked"
                                        ? "var(--accent)"
                                        : d.status === "error"
                                          ? "var(--red)"
                                          : "var(--dim)",
                                  }}
                                >
                                  {d.status}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
