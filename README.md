# DNS-test

A standalone DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool. It tests 46 public resolver endpoints, including all HaGeZi tiers via Control D, AdGuard, Cloudflare, CleanBrowsing, OpenDNS, Quad9, NextDNS, RethinkDNS, LibreDNS, ano.band, CIRA Canadian Shield, DNS4EU, DNS.SB, Digitale Gesellschaft, and Google. Each group uses its own v5 scoring track: privacy, family (adult-content), threat, and unfiltered (performance/correctness).

**Live site:** https://error7.github.io/DNS-test/

This is a static GitHub Pages build (root `index.html` + `assets/`) refreshed daily by GitHub Actions. Resolver details and comparison views list published plain-DNS IPv4 and IPv6 addresses (primary and secondary where published). DoH/DoT-only and single-server encrypted-only resolvers omit unpublished IPs. Control D details follow docs.controld.com free-DNS. Catalog tests run only via the daily GitHub workflow. The site and local server display published results (leaderboard, compare, history/trends, samples, methodology) with no Run Now / Run All controls.

## Quick start

Requires [Bun](https://bun.sh) 1.4.4 (pinned to match CI) or Docker.

```bash
bun install --frozen-lockfile
bun run build
bun run start
```

Or with Docker:

```bash
docker compose up --build
```

Open `http://localhost:3000`. On first run, the server creates `app.db`, applies Drizzle SQL migrations from `drizzle/`, and seeds initial benchmark results. Sample previews come from `data.json` until a local snapshot runs.

### Scripts

- `bun run dev`: build the client and run the server in watch mode
- `bun run start`: start the built production server (`server/dist/index.js`) on `PORT` (default `3000`)
- `bun run build`: build both client (`client/dist/`) and server (`server/dist/`)
- `bun run build:client -- --pages`: build the client and sync the static snapshot to root `index.html` + `assets/` for GitHub Pages
- `bun run typecheck`: typecheck both server and client TypeScript projects
- `bun test`: run unit and integration tests

## Key features

- **Daily snapshot runner:** `.github/workflows/refresh-benchmark.yml` runs the server-side RFC 8484 DoH runner (with HTTP/2 fallback via `node:http2` for Quad9) and publishes `data.json`. The optional Cloudflare Cron Worker in `workers/benchmark-trigger/` triggers `workflow_dispatch` at `11:00 UTC`. GitHub's built-in `19:17 UTC` schedule acts as a fallback and skips unless the latest snapshot in `data.json` is at least 40 hours old. The web UI has no run controls.
- **Sortable leaderboard and HaGeZi tier escalation:** each scoring group (Privacy, Family, Threat Blocking, Unfiltered) has its own section. Click any column to sort by Score, Ads %, Trackers %, Malware %, Latency, or timestamp. A dedicated matrix compares Light → Normal → Pro → Pro++ → Ultimate → TIF. Scores rank within a group only and are not comparable across groups.
- **Trends, comparison, and per-domain diff:** interactive SVG trend charts show history per provider. Side-by-side comparison and per-domain diffs inspect run changes. URL state is deep-linkable (`?tab=`, `?q=`, `?group=`, `?sort=`, `?dir=`, `?resolver=`, `?vs=`, `?trend=`, `?compare=`, `?diff=`, `?run=`, `?batch=`, `?sample=`, plus `#hash` section anchors) with one-click copy-link controls across modals, views, and sections.
- **Static viewer:** browse leaderboard, compare, history & trends, sample sets, and methodology over the published snapshot.
- **30-day retention:** the snapshot pipeline prunes runs older than 30 days from the database and `data.json`. History and trends show only the last 30 days. Each active catalog provider keeps its newest run so a stalled pipeline never empties the leaderboard. Locally saved browser runs are never pruned.

## Scoring (v5, per-group tracks)

From v5, each leaderboard group uses its own scoring track summing to 100. **Scores are not comparable across groups.** A Privacy 80, a Family 80, a Threats 80, and an Unfiltered 80 measure different things. Rates below are blocked/tested fractions per category. The authoritative implementation is `shared/scoring.ts`.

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

- **Privacy track** (All-in-One, Ads & Trackers scopes, unchanged from v4):
  `clamp(35×ads + 35×trackers + 18×malware + 2×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **Family track** (Family scope, new in v5, measures adult-content blocking from HaGeZi's NSFW list instead of reusing the privacy formula):
  `clamp(25×ads + 25×trackers + 25×adult + 15×malware + DNSSEC − Overblock − Errors, 0, 100)`
- **Threats track** (Security-Only scope, splits phishing out of the old combined malware sample):
  `clamp(35×malware + 25×phishing + 10×NRD + DNSSEC + 10×ads + 10×trackers − Overblock − Errors, 0, 100)`
- **Unfiltered track** (no-blocking resolvers, new in v5, previously unscored controls):
  `clamp(Latency + Reliability + DNSSEC + Correctness + Protocol, 0, 100)` with maxima 30/25/20/15/10.
  - Latency uses bands measured from the GitHub Actions runner, so absolute values are vantage-specific and do not predict home latency. Median is worth 20 (≤15 ms full, then 17/14/10/6/3 at ≤30/50/80/120/200 ms). p95 is worth 10 (≤40 ms full, then 8/6/4/2 at ≤80/150/250/400 ms).
  - Reliability is `25 × (1 − max(error rate, latency-probe failure rate))`.
  - Correctness runs a 10-probe random-label NXDOMAIN suite where any returned address counts as a hijack failure. Scoring also folds in Tier-1 should-resolve results, while stored per-run correctness counts hold the raw suite.
  - Protocol points cover measured DoH (5, proven by the run) and DoT (5, probed) only. ECS behaviour and DoQ are **not measured** and earn no points.
- **Bands and grades:** one table (`SCORE_BANDS` in `shared/scoring.ts`) drives band label, letter grade, and color everywhere: 85–100 Excellent (A), 70–84 Strong (B), 55–69 Moderate (C), 40–54 Limited (D), 0–39 Minimal (F). Upper halves add "+" (A+ ≥93, B+ ≥78, C+ ≥63, D+ ≥48). Display always derives band, grade, and color from the score rather than a stored band.
- **Feeds:**
  - Ads/trackers: curated lists, d3ward/toolz, WindowsSpyBlocker, Firebog AdGuard, Firebog EasyPrivacy, Peter Lowe's (pgl.yoyo), StevenBlack, and OISD Small.
  - Adult: HaGeZi NSFW (with official GitLab, Codeberg, and jsDelivr mirror fallbacks).
  - Phishing: Phishing.Database, OpenPhish, and the URLhaus mirror, **repartitioned** out of the pre-v5 combined malware sample.
  - Malware: CERT.PL and Blocklist Project (malware/C2 only from v5).
  - NRD: HaGeZi's 7-day list (with official jsDelivr mirror fallback).
  - At sample-build time, every test domain (phishing included) is checked against unfiltered controls (Cloudflare 1.1.1.1, Google 8.8.8.8). Dead domains are dropped so they never inflate scores.
- **DNSSEC:** partial credit replaces the old 10/5/0 cliff. Scores scale by track weight (10 blocking tracks, 20 unfiltered): `weight × (signed domains resolved / tested) × (broken-signature domains rejected / tested)`. When a component was not measured, it earns 0 of its weight and the run is marked partial. The remaining weights are never renormalized or scaled up, so missing data cannot inflate a score. Runs with too few core samples, an error rate over 15%, or heavy tier-1 overblocking get no composite score.
- **Overblock and error penalties:** on blocking tracks, overblock penalty is `min(30, 5×tier1_blocked + 1.5×tier2_blocked)`. Error penalty scales from 0 at a 2% error rate to 10 at 15%. On the unfiltered track, correctness and reliability catch wrong answers instead.
- **Sub-scores** decompose the composite with track-specific maxima:
  - Privacy: Security /30, Privacy /70.
  - Family: Security /25 (malware+DNSSEC), Privacy /75 (ads+trackers+adult).
  - Threats: Security /80 (malware+phishing+NRD+DNSSEC), Privacy /20 (ads+trackers).
  - Unfiltered: Security /35 (DNSSEC+correctness), Performance /65 (latency+reliability+protocol).
  - Denominators never shrink for partial runs.
- **Noise:** daily resampling swings scores by about **±7 points**. Differences under ~7 points within a group fall inside measurement noise.
- **Version and era note:** stored runs keep their original `scoring_version` and are never rewritten. The UI labels each run's era and breaks trend lines at era changes.
  - The v3 formula changed at 2026-12-08 04:04:18 UTC without a `scoring_version` bump, so stored v3 runs span two formulas.
  - v4 reweighted the two blocking tracks.
  - v5 splits scoring into four per-group tracks.
  - Scores are not comparable across era breaks or tracks.
  - Imported Dec 3 baseline runs store partial historical counts with no composite score and carry their own era label.
  - Retention is 30 days (each provider's newest run is kept), so pre-v5 runs age out as v5 runs accumulate. Once a provider has a complete v5 run, the leaderboard prefers it.

## Server security

The server binds `127.0.0.1` by default (`HOST` to override), and Docker Compose publishes only on localhost. Set `DNS_TEST_TOKEN` in the server environment to require a shared token for mutating and outbound actions. The web UI prompts on the first 401 and saves the token in browser local storage. Without a token, the server logs a startup warning. Set one before exposing the server beyond a trusted LAN. Requests are body-size capped and rate limited.
