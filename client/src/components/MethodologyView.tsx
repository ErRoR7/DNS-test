import { buildRelativeUrl } from "../deeplink";
import { TRACK_WEIGHTS, trackLabel, type GroupTrack } from "../format";
import { SectionAnchor } from "./RunPrimitives";

const TRACK_ORDER: GroupTrack[] = ["privacy", "family", "threats", "unfiltered"];

const TRACK_SCOPES: Record<GroupTrack, string> = {
  privacy: "All-in-One and Ads & Trackers resolvers",
  family: "Family resolvers (adult-content blocking / safe search)",
  threats: "Security-Only resolvers",
  unfiltered: "Unfiltered resolvers (no blocking)",
};

/** Union of scored components across tracks, in display order. */
const COMPONENT_ROWS: Array<{ key: string; label: string }> = [
  { key: "ads", label: "Ads blocked" },
  { key: "trackers", label: "Trackers blocked" },
  { key: "adult", label: "Adult content blocked" },
  { key: "malware", label: "Malware blocked" },
  { key: "phishing", label: "Phishing blocked" },
  { key: "nrd", label: "Newly registered domains blocked" },
  { key: "dnssec", label: "DNSSEC validation" },
  { key: "latency", label: "Latency" },
  { key: "reliability", label: "Reliability" },
  { key: "correctness", label: "Correctness (honest NXDOMAIN, no hijack)" },
  { key: "protocol", label: "Protocol support (DoH 5 + DoT 5)" },
];

function weightFor(track: GroupTrack, key: string): number | null {
  return TRACK_WEIGHTS[track].find((w) => w.key === key)?.points ?? null;
}

export function MethodologyView() {
  const anchorHref = (id: string) => buildRelativeUrl({ tab: "methodology" }, id);

  return (
    <div className="stack-lg">
      <section id="scoring" aria-label="Scoring methodology" className="panel deeplink-target">
        <div className="panel-header">
          <h2>
            Scoring methodology — v5 (per-group tracks)
            <SectionAnchor href={anchorHref("scoring")} label="Scoring methodology" />
          </h2>
        </div>

        <p className="dim" style={{ marginTop: 0 }}>
          From v5 every leaderboard group is scored on <strong>its own track</strong> with weights that match
          what that group is for. Each track sums to 100, but the points buy different things, so{" "}
          <strong>scores are not comparable across groups</strong>: a Privacy 80, a Family 80, a Threats 80 and
          an Unfiltered 80 are four different measurements. Rank within a group; use the category rates (ads,
          adult, phishing, latency, …) to compare across groups. Two groups changed fundamentally in v5:
          Family resolvers are now measured on adult-content blocking (before v5 they were scored on the
          privacy formula and their family filtering was not measured at all), and unfiltered resolvers are now
          scored on performance and correctness (before v5 they were unscored controls).
        </p>

        <div id="tracks" className="table-wrap deeplink-target">
          <table className="data-table" style={{ minWidth: 640 }}>
            <thead>
              <tr>
                <th>Component (points of 100)</th>
                {TRACK_ORDER.map((t) => (
                  <th key={t}>
                    {trackLabel(t)}
                    <div className="dim" style={{ fontSize: 11, fontWeight: 400 }}>
                      {TRACK_SCOPES[t]}
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="mono" style={{ fontSize: 12 }}>
              {COMPONENT_ROWS.map((row) => (
                <tr key={row.key}>
                  <td style={{ fontFamily: "var(--font-sans)" }}>{row.label}</td>
                  {TRACK_ORDER.map((t) => {
                    const w = weightFor(t, row.key);
                    return (
                      <td key={t} className={w === null ? "dim" : undefined}>
                        {w === null ? "—" : w}
                      </td>
                    );
                  })}
                </tr>
              ))}
              <tr>
                <td style={{ fontFamily: "var(--font-sans)", fontWeight: 600 }}>Total</td>
                {TRACK_ORDER.map((t) => (
                  <td key={t}>
                    <strong>{TRACK_WEIGHTS[t].reduce((sum, w) => sum + w.points, 0)}</strong>
                  </td>
                ))}
              </tr>
            </tbody>
          </table>
        </div>

        <div id="formulas" className="formula-box deeplink-target" style={{ marginTop: 14 }}>
          <div>
            <strong>Privacy</strong> = clamp( 35×ads + 35×trackers + 18×malware + 2×NRD + DNSSEC (0–10) −
            Overblock − Errors, 0, 100 )
          </div>
          <div>
            <strong>Family</strong> = clamp( 25×ads + 25×trackers + 25×adult + 15×malware + DNSSEC (0–10) −
            Overblock − Errors, 0, 100 )
          </div>
          <div>
            <strong>Threats</strong> = clamp( 35×malware + 25×phishing + 10×NRD + DNSSEC (0–10) + 10×ads +
            10×trackers − Overblock − Errors, 0, 100 )
          </div>
          <div>
            <strong>Unfiltered</strong> = clamp( Latency (0–30) + Reliability (0–25) + DNSSEC (0–20) +
            Correctness (0–15) + Protocol (0–10), 0, 100 )
          </div>
          <div>
            Rates are blocked/tested fractions per category. Subscores decompose the composite with
            track-specific maxima: Privacy security /30 + privacy /70; Family security /25 (malware+DNSSEC) +
            privacy /75 (ads+trackers+adult); Threats security /80 (malware+phishing+NRD+DNSSEC) + privacy
            /20 (ads+trackers); Unfiltered
            security /35 (DNSSEC+correctness) + performance /65 (latency+reliability+protocol).
          </div>
        </div>

        <ul id="details" className="method-list deeplink-target">
          <li>
            <strong>The base test:</strong> Catalog resolvers are tested once a day by the GitHub Actions
            snapshot runner over DNS-over-HTTPS (RFC 8484). Each run queries the same validated sample sets —
            ads, trackers, malware, phishing, adult content, newly registered domains, should-resolve
            (overblock) tiers and CNAME-cloaked trackers — plus DNSSEC probes, NXDOMAIN correctness probes and
            a dedicated latency phase. Adult and phishing suites run for <em>every</em> provider, not just
            Family/Threats, so their rates stay comparable across groups even where they earn no points.
            Every test domain is validated against both unfiltered controls (Cloudflare 1.1.1.1 and Google
            8.8.8.8) at sample-build time, so a domain that no longer resolves anywhere never inflates a
            blocking score. Which categories feed the score depends on the resolver&apos;s track (table above);
            the rest are still measured and shown as rates.
          </li>
          <li>
            <strong>Privacy track:</strong> Unchanged from v4 — ads and trackers dominate (35 each), malware is
            the security component (18), NRD is a token 2 (observed NRD block rates are tiny: best ever 4.5%,
            mean 0.57%), DNSSEC 10.
          </li>
          <li>
            <strong>Family track (new in v5):</strong> Adult-content blocking is finally measured — 25 points
            from HaGeZi&apos;s NSFW list — alongside ads (25), trackers (25), malware (15) and DNSSEC (10).
            A Family resolver that blocks ads well but lets adult content through can no longer hide behind a
            privacy-track score, and a strong family filter is no longer ranked head-to-head against pure
            ads/trackers resolvers.
          </li>
          <li>
            <strong>Threats track:</strong> Phishing is split out of the old combined malware sample and scored
            separately (25), malware drops from v4&apos;s 85 to 35, NRD rises to 10, and ads/trackers now earn
            a small 10 each — Security-Only resolvers are still not <em>penalized</em> for allowing ads, but
            incidental ad/tracker blocking is worth something. Phishing domains come from Phishing.Database,
            OpenPhish and the URLhaus mirror, <strong>repartitioned</strong> from the pre-v5 malware sample:
            the same feeds, now sampled and scored as their own category instead of being blended into
            malware. <strong>Control validation:</strong> phishing domains are short-lived, so every sampled
            phishing domain must resolve via the unfiltered controls at sample-build time; a phishing domain
            that is already dead is dropped rather than counted as &ldquo;blocked&rdquo; for everyone.
          </li>
          <li>
            <strong>Unfiltered track (new in v5):</strong> Resolvers that block nothing are scored on how well
            they do the plain job: <strong>latency 30</strong> (median 20 pts: ≤15&nbsp;ms=20, ≤30=17, ≤50=14,
            ≤80=10, ≤120=6, ≤200=3, &gt;200=0; p95 10 pts: ≤40&nbsp;ms=10, ≤80=8, ≤150=6, ≤250=4, ≤400=2,
            &gt;400=0),{" "}
            <strong>reliability 25</strong> (answers without errors), <strong>DNSSEC 20</strong> (double weight:
            validation is core value when there is no filtering), <strong>correctness 15</strong> and{" "}
            <strong>protocol support 10</strong>. <strong>Vantage caveat:</strong> latency is measured from the
            GitHub Actions runner, not from your network — absolute milliseconds say as much about the
            runner&apos;s location and the resolver&apos;s anycast routing from there as about the speed you
            would see at home. Compare unfiltered latency scores with each other, not with your own ping.
          </li>
          <li>
            <strong>Correctness (unfiltered, 15 pts):</strong> An unfiltered resolver must answer honestly:
            nonexistent names return NXDOMAIN with no addresses (not a hijacked search page or a wildcard
            answer), and real names return their real answers. The suite sends 10 random-label NXDOMAIN probes
            (under iana.org / wikipedia.org / w3.org / mozilla.org / .invalid); any address returned for a name
            that cannot exist is a hijack failure, and any other answered RCODE fails too — only transport
            errors are excluded. Scoring also folds in Tier-1 should-resolve results, so the scored rate
            covers both directions; the stored correctness counts shown per run are the raw NXDOMAIN suite.
          </li>
          <li>
            <strong>Protocol support (unfiltered, 10 pts):</strong> Measured: DNS-over-HTTPS (5, proven by the
            run itself) and DNS-over-TLS (5, credited when the DoT probe answers correctly). <strong>Not measured:</strong> EDNS
            Client Subnet (ECS) behaviour and DNS-over-QUIC (DoQ) — they earn no points and their absence is
            not penalized; the 10 points cover DoH + DoT only.
          </li>
          <li>
            <strong>Versioning &amp; eras:</strong> Every run carries a <code>scoring_version</code>; stored
            scores are never rewritten when the formula changes, so trends must not mix versions. v5 is a new
            era: trend lines break at the v4→v5 boundary and &ldquo;best&rdquo; highlighting in Compare only
            applies within the same era <em>and</em> track. Note that <strong>v3 spans two formulas</strong>:
            the formula changed at 2026-12-08 04:04:18 UTC without a version bump, so v3 runs before and after
            that instant are not comparable either (runs earlier on Dec 8 are still the old formula). A trend
            crossing any era break (or a partial baseline import) shows a formula change, not a resolver
            change. The leaderboard prefers each provider&apos;s newest complete v5 run once one exists.
          </li>
          <li>
            <strong>Retention:</strong> Historical runs are kept for the <strong>last 30 days</strong> only;
            older runs drop off the published snapshot (each provider&apos;s newest run is always kept, so a
            stalled daily pipeline never empties the leaderboard). As v5 runs accumulate, pre-v5 runs age out
            of the window; era labels remain on every run while it is retained. Locally imported runs in your
            browser are not pruned.
          </li>
          <li>
            <strong>Blocked classification (ordered):</strong> Truncated (TC) answers → Error (never Blocked);
            RFC 8914 EDE 18 → Error; EDE 15/16/17 → Blocked; SERVFAIL → Error; NXDOMAIN → Blocked; REFUSED →
            Blocked only while the random-label canary (<code>canary-*.example.com</code>) responds with
            NOERROR or NXDOMAIN; any other non-zero RCODE (including extended RCODEs like BADVERS) → Error;
            NOERROR with NODATA or sinkhole IPs (<code>0.0.0.0</code>, <code>127.0.0.1</code>, <code>::</code>,{" "}
            <code>::1</code>, OpenDNS <code>146.112.61.0/24</code>, AdGuard <code>94.140.14.33</code>/<code>.35</code>,{" "}
            DNS4EU <code>51.15.69.11</code>) → Blocked; real answers → Allowed. Wire
            responses are verified (QR bit, transaction ID, echoed question) before classification.
          </li>
          <li>
            <strong>DNSSEC (smoothed):</strong> Queries use <code>DO=1, CD=0</code>. Credit is the track weight
            (10 on the blocking tracks, 20 unfiltered) × (valid signed domains resolved ÷ valid probes
            answered) × (broken-signature domains rejected with SERVFAIL ÷ invalid probes answered), so each
            probe moves the score by a fraction instead of the old 10/5/0 cliff. If either side gets no answers
            at all, DNSSEC is unmeasured and earns 0 of its weight (status: partial) — the remaining components
            are never scaled up to hide the gap.
          </li>
          <li>
            <strong>Overblocking (blocking tracks):</strong> −5.0 pts per blocked Tier-1 core service, −1.5 pts
            per Tier-2 service, capped at −30; the penalty always applies. If fewer than 30 overblock domains
            were tested the run is flagged partial rather than silently complete. Blocking 4 or more Tier-1
            core services withholds the composite score (&ldquo;High overblock&rdquo;). On the unfiltered track
            there is no overblock penalty — wrong answers are caught by correctness and reliability instead.
          </li>
          <li>
            <strong>Partial / incomplete:</strong> A component below its minimum sample earns 0 of its weight —
            missing data never inflates a score — and the run is marked partial with a machine-readable flag;
            subscore denominators stay at the full track maxima so the shortfall stays visible. A core category
            below its minimum withholds the score (incomplete) — core includes adult on the family track,
            phishing on the threats track, and latency + correctness on the unfiltered track. Historical browser/My-DNS quick runs (imported
            or previously saved locally) use smaller explicit sample gates and are always flagged partial
            (small sample); catalog tests run only via the daily GitHub snapshot. Imported Dec 3 baseline runs
            are partial historical counts with no composite score and are labeled as their own era.
          </li>
          <li>
            <strong>Error penalty (blocking tracks):</strong> Scored blocking-category error rate ≤ 2% → 0;
            2–15% → −10×(rate−0.02)/0.13 + Degraded badge; &gt; 15% → score withheld
            (&ldquo;Unreliable&rdquo;). Latency and DNSSEC probes are excluded from this rate so they cannot
            dilute it. Rate-limit responses (HTTP 429 / rate-limit 503) are retried with AIMD backoff and
            tracked separately as throttle retries. On the unfiltered track, errors feed the reliability
            component directly.
          </li>
          <li>
            <strong>Latency measurement:</strong> Measured sequentially in a dedicated final phase under a quiet
            lock: 1 fresh-connection probe, 8 cached popular names, 8 warm-repeat probes (pure cache-hit
            path), and 6 uncached random-label probes, carrying EDNS NSID (RFC 5001) to report the answering
            PoP. Scored only on the unfiltered track (30 pts: median 20 + p95 10, banded as above);
            informational for the blocking tracks. The Fast/Fair/Slow chips elsewhere are display bands only.
          </li>
          <li>
            <strong>Bands &amp; grades:</strong> 85–100 Excellent (A) · 70–84 Strong (B) · 55–69 Moderate (C) ·
            40–54 Limited (D) · 0–39 Minimal (F), on every track. The letter grade is the band — one table
            drives band, grade, and color — and &ldquo;+&rdquo; marks the upper half of a band (A+ ≥93, B+ ≥78,
            C+ ≥63, D+ ≥48). Wherever a band is shown it carries its track qualifier (e.g.
            &ldquo;Strong (family track)&rdquo;) because bands are not comparable across groups; pre-v5 runs
            keep their era&apos;s caveats (Family: privacy track, adult-content filtering not scored).
          </li>
          <li>
            <strong>Noise:</strong> Daily resampling swings scores by about <strong>±7 points</strong>, so
            differences under ~7 points within a group are within measurement noise.
          </li>
        </ul>
      </section>

      <section id="feeds" aria-label="Data sources" className="panel deeplink-target">
        <div className="panel-header">
          <h2>
            Sample feeds &amp; sources
            <SectionAnchor href={anchorHref("feeds")} label="Sample feeds and sources" />
          </h2>
        </div>
        <ul className="method-list">
          <li>
            <strong>Ads &amp; Trackers:</strong> Curated domain lists augmented with disjoint reservoir samples
            from{" "}
            <a href="https://github.com/d3ward/toolz" target="_blank" rel="noreferrer">
              d3ward/toolz
            </a>
            ,{" "}
            <a href="https://github.com/crazy-max/WindowsSpyBlocker" target="_blank" rel="noreferrer">
              WindowsSpyBlocker
            </a>
            , Firebog AdGuard, Firebog EasyPrivacy, Peter Lowe&apos;s (pgl.yoyo), StevenBlack, and OISD Small.
          </li>
          <li>
            <strong>Adult content:</strong> HaGeZi&apos;s NSFW list (with official GitLab, Codeberg, and jsDelivr
            mirror fallbacks), reservoir-sampled and control-validated like every other category. Scored on the
            family track (25).
          </li>
          <li>
            <strong>Phishing:</strong> Reservoir-sampled across Phishing.Database, OpenPhish and the URLhaus
            mirror — the phishing feeds that used to be blended into the malware sample, repartitioned into
            their own category in v5 and control-validated so dead phishing domains are dropped. Scored on the
            threats track (25).
          </li>
          <li>
            <strong>Malware:</strong> Reservoir-sampled (4 MB stream cap) across CERT.PL and the Blocklist
            Project malware list (malware/C2 only from v5; phishing feeds moved to the phishing category).
          </li>
          <li>
            <strong>Newly Registered Domains (NRD):</strong> Reservoir-sampled from HaGeZi&apos;s 7-day NRD list
            (with official jsDelivr mirror fallback).
          </li>
        </ul>
      </section>
    </div>
  );
}
