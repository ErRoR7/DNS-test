export function MethodologyView() {
  return (
    <div className="stack-lg">
      <section aria-label="Scoring methodology" className="panel">
        <div className="panel-header">
          <h2>Scoring methodology — v4</h2>
        </div>

        <div className="formula-box">
          <div>
            <strong>Privacy track</strong> = clamp( 35×ads + 35×trackers + 18×malware + 2×NRD + DNSSEC (0–10) −
            Overblock − Errors, 0, 100 )
          </div>
          <div>
            <strong>Threats track</strong> = clamp( 85×malware + 5×NRD + DNSSEC (0–10) − Overblock − Errors, 0, 100 )
          </div>
          <div>
            Subscores decompose the composite: Privacy track security = malware+NRD+DNSSEC points (max 30) and
            privacy = ads+trackers points (max 70); Threats track security is the full 100-point decomposition.
          </div>
        </div>

        <ul className="method-list">
          <li>
            <strong>Versioning:</strong> Every run carries a <code>scoring_version</code>; stored scores are never
            rewritten when the formula changes, so trends must not mix versions. Note that <strong>v3 spans two
            formulas</strong>: the formula changed at 2026-12-08 04:04:18 UTC without a version bump, so v3 runs
            before and after that instant are not comparable either (runs earlier on Dec 8 are still the old
            formula) — a trend crossing that instant (or crossing into v4, or a partial baseline import) shows a
            formula change, not a resolver change.
          </li>
          <li>
            <strong>Retention:</strong> Historical runs are kept for the <strong>last 30 days</strong> only;
            older runs drop off the published snapshot (each provider's newest run is always kept, so a stalled
            daily pipeline never empties the leaderboard). Locally imported runs in your browser are not pruned.
          </li>
          <li>
            <strong>Why NRD shrank in v4:</strong> Across all measured runs the best NRD block rate ever observed was
            4.5% (mean 0.57%) — at v3 weights (5 pts privacy / 15 pts threats) NRD was dead weight that capped the
            threats track near 85 and kept every Security-Only resolver under 60. v4 cuts NRD to 2 / 5 pts and moves
            the freed points to malware (15→18 privacy, 75→85 threats), which resolvers actually differentiate on.
          </li>
          <li>
            <strong>Two tracks:</strong> All-in-One, Ads &amp; Trackers, and Family resolvers use the Privacy track.
            Security-Only resolvers use the Threats track and are never penalized for allowing ads/trackers. Unfiltered
            controls are reference baselines and receive no composite score. <strong>Family caveat:</strong> Family
            resolvers are scored on the privacy track, but their adult-content filtering is not measured — a Family
            band describes ad/tracker/malware blocking only and is not directly comparable to an All-in-One band.
          </li>
          <li>
            <strong>Denominator rule:</strong> Every test domain is validated against both unfiltered controls
            (Cloudflare 1.1.1.1 and Google 8.8.8.8) at sample-build time so dead domains never inflate scores.
          </li>
          <li>
            <strong>Blocked classification (ordered):</strong> Truncated (TC) answers → Error (never Blocked); RFC 8914
            EDE 18 → Error; EDE 15/16/17 → Blocked; SERVFAIL → Error; NXDOMAIN → Blocked; REFUSED → Blocked only while
            the random-label canary (<code>canary-*.example.com</code>) responds with NOERROR or NXDOMAIN; any other
            non-zero RCODE (including extended RCODEs like BADVERS) → Error; NOERROR with NODATA or sinkhole IPs (
            <code>0.0.0.0</code>, <code>127.0.0.1</code>, <code>::</code>, <code>::1</code>, OpenDNS{" "}
            <code>146.112.61.0/24</code>) → Blocked; real answers → Allowed. Wire responses are verified (QR bit,
            transaction ID, echoed question) before classification.
          </li>
          <li>
            <strong>DNSSEC (0–10 pts, smoothed):</strong> Queries use <code>DO=1, CD=0</code>. Credit is
            10 × (valid signed domains resolved ÷ valid probes answered) × (broken-signature domains rejected with
            SERVFAIL ÷ invalid probes answered), so each probe moves the score by a fraction instead of the old
            10/5/0 cliff that swung composites by 5–11 points overnight on one flaky domain. If either side gets no
            answers at all, DNSSEC is unmeasured and earns 0 of its 10 points (status: partial) — the remaining
            components are never scaled up to hide the gap.
          </li>
          <li>
            <strong>Overblocking:</strong> −5.0 pts per blocked Tier-1 core service, −1.5 pts per Tier-2 service,
            capped at −30; the penalty always applies. If fewer than 30 overblock domains were tested the run is
            flagged partial rather than silently complete. Blocking 4 or more Tier-1 core services withholds the
            composite score (&ldquo;High overblock&rdquo;).
          </li>
          <li>
            <strong>Partial / incomplete:</strong> A component below its minimum sample (NRD, DNSSEC) earns 0 of
            its weight — missing data never inflates a score — and the run is marked partial with a machine-readable
            flag; subscore denominators stay at the full track maxima (30/70, or 100 on the threats track) so the
            shortfall stays visible. A core category below its minimum withholds the score (incomplete). Historical
            browser/My-DNS quick runs (imported or previously saved locally) use the same v4 formula with smaller
            explicit sample gates and are always flagged partial (small sample); catalog tests run only via the daily
            GitHub snapshot. Imported Dec 3 baseline runs are partial historical counts with no composite
            score and are labeled as their own era.
          </li>
          <li>
            <strong>Error penalty:</strong> Scored blocking-category error rate ≤ 2% → 0; 2–15% →
            −10×(rate−0.02)/0.13 + Degraded badge; &gt; 15% → score withheld (&ldquo;Unreliable&rdquo;). Latency and
            DNSSEC probes are excluded from this rate so they cannot dilute it. Rate-limit responses (HTTP 429 /
            rate-limit 503) are retried with AIMD backoff and tracked separately as throttle retries.
          </li>
          <li>
            <strong>Latency (informational, 0 pts):</strong> Measured sequentially in a dedicated final phase under a
            quiet lock: 1 fresh-connection probe, 8 cached popular names, 8 warm-repeat probes (pure cache-hit path),
            and 6 uncached random-label probes, carrying EDNS NSID (RFC 5001) to report the answering PoP.
          </li>
          <li>
            <strong>Bands &amp; grades:</strong> 85–100 Excellent · 70–84 Strong · 55–69 Moderate · 40–54 Limited · 0–39
            Minimal. Letter grades (A+ ≥90, A ≥82, B+ ≥74, B ≥66, C ≥55, D ≥40, F &lt;40) are display-only. Wherever
            a band is shown it carries its scope caveat (Family: privacy track, adult-content filtering not scored;
            Security-Only: threats track).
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
