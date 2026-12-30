# DNS-test

A standalone DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool that tests 46 public resolver endpoints (including all HaGeZi tiers via Control D, AdGuard, Cloudflare, CleanBrowsing, OpenDNS, Quad9, NextDNS, RethinkDNS, LibreDNS, ano.band, CIRA Canadian Shield, DNS4EU, DNS.SB, Digitale Gesellschaft, and Google) scoring each group on its own v5 track: privacy, family (adult-content), threat, and unfiltered (performance/correctness).

**Live site:** https://error7.github.io/DNS-test/ — a static GitHub Pages build (root `index.html` + `assets/`) refreshed by a daily GitHub Actions snapshot. Catalog providers list their published plain-DNS IPv4 and IPv6 addresses (primary and secondary where published; DoH/DoT-only or single-server encrypted-only resolvers omit unpublished IPs; Control D details per docs.controld.com free-DNS) in the resolver details and comparison views. Catalog tests run only via that daily GitHub workflow — the site and local server view the published results (leaderboard, compare, history/trends, samples, methodology) with no Run Now / Run All controls.

## Quick Start

Requires [Bun](https://bun.sh) 1.4.4 (pinned, matching CI; or Docker).

```bash
bun install --frozen-lockfile
bun run build
bun run start
```

Or with Docker:

```bash
docker compose up --build
```

Open `http://localhost:3000`. On first run, the server automatically creates `app.db`, applies all Drizzle SQL migrations in `drizzle/`, and seeds initial benchmark results (with sample previews served from `data.json` until a local snapshot runs).

### Scripts

- `bun run dev` — Build the client and run the server in watch mode
- `bun run start` — Start the built production server (`server/dist/index.js`) on `PORT` (default `3000`)
- `bun run build` — Build both client (`client/dist/`) and server (`server/dist/`)
- `bun run build:client -- --pages` — Build client and sync static snapshot to root `index.html` + `assets/` for GitHub Pages
- `bun run typecheck` — Typecheck both server and client TypeScript projects
- `bun test` — Run unit and integration tests

## Key Features

- **Daily Snapshot Runner**: Tests run via `.github/workflows/refresh-benchmark.yml`, which executes the server-side RFC 8484 DoH runner (HTTP/2 fallback via `node:http2` for Quad9) and publishes `data.json`. Primary daily runs are triggered at `11:00 UTC` by the optional Cloudflare Cron Worker in `workers/benchmark-trigger/` (`workflow_dispatch`); GitHub's built-in `19:17 UTC` schedule acts as a fallback and skips unless the latest snapshot in `data.json` is at least 40 hours old. The web UI has no run controls.
- **Sortable Leaderboard & HaGeZi Tier Escalation**: One section per scoring group (Privacy, Family, Threat Blocking, Unfiltered); click any column to sort by Score, Ads %, Trackers %, Malware %, Latency, or timestamp, plus a dedicated Light → Normal → Pro → Pro++ → Ultimate → TIF escalation matrix. Scores rank within a group only — they are not comparable across groups.
- **Historical Trends, Comparison & Per-Domain Diff**: Interactive SVG trend charts per provider, side-by-side multi-run comparison, per-domain diffs, and full deep-linkable URL state (`?tab=`, `?q=`, `?group=`, `?sort=`, `?dir=`, `?resolver=`, `?vs=`, `?trend=`, `?compare=`, `?diff=`, `?run=`, `?batch=`, `?sample=`, plus section `#hash` anchors) with one-click copy-link controls across modals, views, and sections.
- **Static Viewer**: Leaderboard, compare, history & trends, sample sets, and methodology over the published snapshot.
- **30-Day Retention**: Historical runs drop off after 30 days — the snapshot pipeline prunes older runs from the database and `data.json`, and history/trends show only the last 30 days. Safeguard: each active catalog provider's newest run is always kept, so a stalled daily pipeline never empties the leaderboard. Locally saved runs in your browser are never pruned.

## Scoring (v5 — per-group tracks)

From v5 each leaderboard group is scored on its own track with its own
weights (each sums to 100). **Scores are not comparable across groups** — a
Privacy 80, a Family 80, a Threats 80 and an Unfiltered 80 measure different
things. Rates below are blocked/tested fractions per category. The
authoritative implementation is `shared/scoring.ts`; this section mirrors it.

| Component | Privacy | Family | Threats | Unfiltered |
| --- | ---: | ---: | ---: | ---: |
| Ads | 35 | 25 | 10 | — |
| Trackers | 35 | 25 | 10 | — |
| Adult content | — | 25 | — | — |
| Malware | 18 | 15 | 35 | — |
| Phishing | — | — | 25 | — |
| NRD | 2 | — | 10 | — |
| DNSSEC | 10 | 10 | 10 | 20 |
| Latency | — | — | — | 30 |
| Reliability | — | — | — | 25 |
| Correctness | — | — | — | 15 |
| Protocol (DoH 5 + DoT 5) | — | — | — | 10 |

- **Privacy track** (All-in-One, Ads & Trackers scopes; unchanged from v4):
  `clamp(35×ads + 35×trackers + 18×malware + 2×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **Family track** (Family scope; new in v5 — adult-content blocking is now
  measured from HaGeZi's NSFW list instead of Family resolvers being scored
  on the privacy formula):
  `clamp(25×ads + 25×trackers + 25×adult + 15×malware + DNSSEC − Overblock − Errors, 0, 100)`
- **Threats track** (Security-Only scope; phishing split out of the old
  combined malware sample):
  `clamp(35×malware + 25×phishing + 10×NRD + DNSSEC + 10×ads + 10×trackers − Overblock − Errors, 0, 100)`
- **Unfiltered track** (no-blocking resolvers; new in v5 — previously
  unscored controls):
  `clamp(Latency + Reliability + DNSSEC + Correctness + Protocol, 0, 100)`
  with component maxima 30/25/20/15/10. Latency is banded (median worth 20:
  ≤15 ms full, then 17/14/10/6/3 at ≤30/50/80/120/200 ms; p95 worth 10:
  ≤40 ms full, then 8/6/4/2 at ≤80/150/250/400 ms) and is measured from the
  GitHub Actions runner — absolute values are vantage-specific, not a
  prediction of latency from a home network. Reliability is
  `25 × (1 − max(error rate, latency-probe failure rate))`. Correctness is a
  10-probe random-label NXDOMAIN suite (any returned address = hijack
  failure); scoring also folds in Tier-1 should-resolve results, while the
  stored per-run correctness counts are the raw suite. Protocol points cover
  measured DoH (5, proven by the run) + DoT (5, probed) only; ECS behaviour
  and DoQ are **not measured** and earn no points.
- **Bands & grades:** one table (`SCORE_BANDS` in `shared/scoring.ts`)
  drives band label, letter grade, and color on every surface:
  85–100 Excellent (A) · 70–84 Strong (B) · 55–69 Moderate (C) ·
  40–54 Limited (D) · 0–39 Minimal (F), with "+" for the upper half of a
  band (A+ ≥93, B+ ≥78, C+ ≥63, D+ ≥48). Display derives band/grade/color
  from the score, never from a stored band.
- **Feeds:** ads/trackers from curated lists + d3ward/toolz +
  WindowsSpyBlocker + Firebog AdGuard + Firebog EasyPrivacy + Peter Lowe's
  (pgl.yoyo) + StevenBlack + OISD Small; adult from HaGeZi NSFW; phishing from
  Phishing.Database, OpenPhish and the URLhaus mirror — **repartitioned**
  out of the pre-v5 combined malware sample into its own category; malware
  from CERT.PL + Blocklist Project (malware/C2 only from v5); NRD from
  HaGeZi's 7-day list. Every test domain, phishing included, is
  control-validated against the unfiltered controls (Cloudflare 1.1.1.1,
  Google 8.8.8.8) at sample-build time, so dead domains never inflate a
  score — especially important for short-lived phishing domains.
- **DNSSEC** is smoothed by probe fraction, scaled to the track weight
  (10 blocking tracks, 20 unfiltered):
  `weight × (signed domains resolved / tested) × (broken-signature domains
  rejected / tested)` — partial credit instead of the old 10/5/0 cliff. When
  a component was not measured it earns 0 of its weight and the run is marked
  partial — the remaining weights are never renormalized/scaled up, so
  missing data cannot inflate a score. Runs with too few core samples, an
  error rate over 15%, or heavy tier-1 overblocking get no composite score.
- **Overblock** penalty (blocking tracks): `min(30, 5×tier1_blocked +
  1.5×tier2_blocked)`. **Error** penalty scales from 0 at a 2% error rate to
  10 at 15%. On the unfiltered track, wrong answers are caught by correctness
  and reliability instead.
- Sub-scores decompose the composite with track-specific maxima: Privacy
  Security /30 + Privacy /70; Family Security /25 (malware+DNSSEC) + Privacy
  /75 (ads+trackers+adult); Threats Security /80 (malware+phishing+NRD+DNSSEC)
  + Privacy /20 (ads+trackers);
  Unfiltered Security /35 (DNSSEC+correctness) + Performance /65
  (latency+reliability+protocol). Denominators never shrink for partial runs.
- **Noise:** daily resampling swings scores by about **±7 points**, so
  differences under ~7 points within a group are within measurement noise.
- **Version/era note:** stored runs are never rewritten when the formula
  changes; every run carries its `scoring_version` and the UI labels its era
  and breaks trend lines at era changes. The v3 formula changed at
  2026-12-08 04:04:18 UTC without a `scoring_version` bump, so stored v3 runs
  span two formulas; v4 reweighted the two blocking tracks; v5 (above) splits
  into four per-group tracks. Scores are not comparable across an era break
  or across tracks. Imported Dec 3 baseline runs are partial historical
  counts with no composite score, labeled as their own era. Retention is
  30 days (each provider's newest run always kept), so pre-v5 runs age out of
  the published snapshot as v5 runs accumulate; the leaderboard prefers each
  provider's newest complete v5 run once one exists.

## Server security

The server binds `127.0.0.1` by default (`HOST` to override) and Docker
Compose publishes only on localhost. Mutating/outbound actions can require a
shared token: set `DNS_TEST_TOKEN` in the server environment; the web UI
prompts for it on first 401 and stores it in browser local storage. Without a
token the server logs a startup warning — set one before exposing the server
beyond a trusted LAN. Requests are body-size capped and rate limited.
