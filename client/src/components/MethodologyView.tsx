export function MethodologyView() {
  return (
    <div className="stack-lg">
      <section aria-label="Scoring methodology" className="panel">
        <div className="panel-header">
          <h2>Scoring methodology — v3</h2>
        </div>

        <div className="formula-box">
          <div>
            <strong>Privacy track</strong> = clamp( 35×malware + 25×ads + 25×trackers + 5×NRD + DNSSEC − Overblock −
            Errors, 0, 100 )
          </div>
          <div>
            <strong>Threats track</strong> = clamp( 75×malware + 15×NRD + DNSSEC − Overblock − Errors, 0, 100 )
          </div>
        </div>

        <ul className="method-list">
          <li>
            <strong>Two tracks:</strong> All-in-One, Ads &amp; Trackers, and Family resolvers use the Privacy track.
            Security-Only resolvers use the Threats track and are never penalized for allowing ads/trackers. Unfiltered
            controls are reference baselines and receive no composite score.
          </li>
          <li>
            <strong>Denominator rule:</strong> Every test domain is validated against both unfiltered controls
            (Cloudflare 1.1.1.1 and Google 8.8.8.8) at sample-build time so dead domains never inflate scores.
          </li>
          <li>
            <strong>Blocked classification (ordered):</strong> RFC 8914 EDE 18 → Error; EDE 15/16/17 → Blocked; SERVFAIL
            → Error; NXDOMAIN → Blocked; REFUSED → Blocked only while the random-label canary (
            <code>canary-*.example.com</code>) responds with NOERROR or NXDOMAIN; any other non-zero RCODE (including
            extended RCODEs like BADVERS) → Error; NOERROR with NODATA or sinkhole IPs (<code>0.0.0.0</code>,{" "}
            <code>127.0.0.1</code>, <code>::</code>, <code>::1</code>, OpenDNS <code>146.112.61.0/24</code>) → Blocked;
            real answers → Allowed.
          </li>
          <li>
            <strong>DNSSEC (0 / 5 / 10 pts):</strong> Queries use <code>DO=1, CD=0</code>. Full pass (all valid signed
            domains resolve AND all invalid domains return SERVFAIL) = 10 pts; one invalid slipping through with no
            valid broken = 5 pts; otherwise 0 pts (or excluded as partial if all DNSSEC probes suffer transport errors).
          </li>
          <li>
            <strong>Overblocking:</strong> −5.0 pts per blocked Tier-1 core service, −1.5 pts per Tier-2 service,
            capped at −30. Blocking 4 or more Tier-1 core services withholds the composite score (&ldquo;High
            overblock&rdquo;).
          </li>
          <li>
            <strong>Error penalty:</strong> Scored-suite error rate ≤ 2% → 0; 2–15% → −10×(rate−0.02)/0.13 + Degraded
            badge; &gt; 15% → score withheld (&ldquo;Unreliable&rdquo;). Rate-limit responses (HTTP 429 / rate-limit
            503) are retried with AIMD backoff and tracked separately as throttle retries.
          </li>
          <li>
            <strong>Latency (informational, 0 pts):</strong> Measured sequentially in a dedicated final phase under a
            quiet lock: 1 fresh-connection probe, 8 cached popular names, 8 warm-repeat probes (pure cache-hit path),
            and 6 uncached random-label probes, carrying EDNS NSID (RFC 5001) to report the answering PoP.
          </li>
          <li>
            <strong>Bands &amp; grades:</strong> 85–100 Excellent · 70–84 Strong · 55–69 Moderate · 40–54 Limited · 0–39
            Minimal. Letter grades (A+ ≥90, A ≥82, B+ ≥74, B ≥66, C ≥55, D ≥40, F &lt;40) are display-only.
          </li>
        </ul>
      </section>

      <section aria-label="Data sources" className="panel">
        <div className="panel-header">
          <h2>Sample feeds &amp; sources</h2>
        </div>
        <ul className="method-list">
          <li>
            <strong>Ads &amp; Trackers:</strong> Curated domain lists augmented with disjoint reservoir samples from{" "}
            <a href="https://github.com/d3ward/toolz" target="_blank" rel="noreferrer">
              d3ward/toolz
            </a>{" "}
            and{" "}
            <a href="https://github.com/crazy-max/WindowsSpyBlocker" target="_blank" rel="noreferrer">
              WindowsSpyBlocker
            </a>
            .
          </li>
          <li>
            <strong>Malware &amp; Phishing:</strong> Reservoir-sampled (4 MB stream cap) across Phishing.Database,
            CERT.PL, OpenPhish, and the Blocklist Project malware list.
          </li>
          <li>
            <strong>Newly Registered Domains (NRD):</strong> Reservoir-sampled from HaGeZi&apos;s 7-day NRD list.
          </li>
        </ul>
      </section>
    </div>
  );
}
