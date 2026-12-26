# DNS-test

A standalone DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool that tests 30 public resolver endpoints (including all HaGeZi tiers via Control D, AdGuard, Cloudflare, CleanBrowsing, OpenDNS, Quad9, DNS4EU, and Google) plus custom DoH endpoints, scoring them on privacy and threat blocking.

**Live site:** https://error7.github.io/DNS-test/ — a static GitHub Pages build (root `index.html` + `assets/`) refreshed by a daily GitHub Actions snapshot; most resolvers can also be re-tested live in your browser there.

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

Open `http://localhost:3000`. On first run, the server automatically creates `app.db`, applies all Drizzle SQL migrations in `drizzle/`, and seeds initial benchmark results from `data.json`.

### Scripts

- `bun run dev` — Build the client and run the server in watch mode
- `bun run start` — Start the production server on `PORT` (default `3000`)
- `bun run build` — Build both client (`client/dist/`) and server (`server/dist/`)
- `bun run build:client -- --pages` — Build client and sync static snapshot to root `index.html` + `assets/` for GitHub Pages
- `bun run typecheck` — Typecheck both server and client TypeScript projects
- `bun test` — Run unit and integration tests

## Key Features

- **Server-side & In-browser DoH Runner**: Full RFC 8484 DoH POST (with HTTP/2 fallback via `node:http2` for Quad9) on the server, plus a live in-browser DoH runner on static hosts (GitHub Pages) with optional Cloudflare Worker CORS proxy ([workers/doh-proxy.js](workers/doh-proxy.js)).
- **Sortable Leaderboard & HaGeZi Tier Escalation**: Click any column to sort by Score, Ads %, Trackers %, Malware %, Latency, or timestamp, plus a dedicated Light → Normal → Pro → Pro++ → Ultimate → TIF escalation matrix.
- **Quick Domain Lookup & Protocol Inspector**: Test any single domain (`A` / `AAAA` / `CNAME`) across all 30 resolvers, compare DoH vs. DoT (port 853) vs. Plain TCP (port 53), and run QNAME minimization, EDNS Client Subnet (ECS), and DNSSEC `AD`-flag privacy checks.
- **Historical Trends, Comparison & Per-Domain Diff**: Interactive SVG trend charts per provider, side-by-side multi-run comparison, per-domain diffs, and shareable URL query state (`?tab=`, `?q=`, `?group=`, `?compare=`, `?run=`).
- **Real-time SSE Updates & Daily GitHub Actions Snapshot**: Live queue/run updates over `GET /api/events` (SSE), plus a daily scheduled (06:00 UTC) + manual GitHub Actions workflow (`.github/workflows/refresh-benchmark.yml`) to refresh `data.json` and the static Pages build.

## Scoring (v4)

Rates below are blocked/tested fractions per category. The authoritative
implementation is `shared/scoring.ts`; this section mirrors it.

- **Privacy track** (All-in-One, Ads & Trackers, and Family scopes):
  `clamp(35×ads + 35×trackers + 18×malware + 2×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **Threats track** (Security-Only scope):
  `clamp(85×malware + 5×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **DNSSEC** is up to 10 points, smoothed by probe fraction:
  `10 × (signed domains resolved / tested) × (broken-signature domains
  rejected / tested)` — partial credit instead of the old 10/5/0 cliff.
  NRD's weight was cut in v4 (2 privacy / 5 threats, from 5 / 15) because
  observed NRD block rates are tiny (best ever 4.5%); the freed points moved
  to malware. When NRD or DNSSEC was not measured, that component earns 0 of
  its weight and the run is marked partial — the remaining weights are never
  renormalized/scaled up, so missing data cannot inflate a score above what
  the measured components earned (an under-tested overblock suite also flags
  partial, but its penalty still applies). Runs with too few core samples, an
  error rate over 15%, or heavy tier-1 overblocking get no composite score.
- **Overblock** penalty: `min(30, 5×tier1_blocked + 1.5×tier2_blocked)`.
  **Error** penalty scales from 0 at a 2% error rate to 10 at 15%.
- Sub-scores: on the privacy track, Security = `18×malware + 2×NRD + DNSSEC`
  (max 30) and Privacy = `35×ads + 35×trackers` (max 70); on the threats
  track, Security is the full pre-penalty composite decomposition (max 100).
  Denominators never shrink for partial runs — an unmeasured component just
  leaves its points unearned.
- Family-scope resolvers also block adult content / enforce safe search, but
  are scored on the privacy-track formula — the band does not measure
  family-filtering quality, and is labeled with that caveat wherever shown.
- Latency is measured in a dedicated probe phase (connect, cached, warm
  repeat, uncached, NSID PoP) and reported as informational (0 points).
- **Noise:** daily resampling swings scores by about **±7 points**, so
  differences under ~7 points are within measurement noise.
- **Version note:** the v3 formula changed at 2026-12-08 04:04:18 UTC
  without a `scoring_version` bump, so stored v3 runs span two formulas
  (before vs. from that instant; runs earlier on Dec 8 are still the old
  formula). The UI labels each run's scoring era and breaks trend lines at
  era changes; scores are not directly comparable across a break. Imported
  Dec 3 baseline runs are partial historical counts with no composite score,
  labeled as their own era. v4 (above) supersedes v3 — runs scored under it
  carry `scoring_version: 4`, and stored v3 runs are never rewritten.

The My DNS leak test uses [ipleak.net](https://ipleak.net) detection
endpoints: running it sends your public IP and DNS resolver addresses to
ipleak.net. Nothing is sent until you start the test.

## Server security

The server binds `127.0.0.1` by default (`HOST` to override) and Docker
Compose publishes only on localhost. Mutating/outbound actions can require a
shared token: set `DNS_TEST_TOKEN` in the server environment; the web UI
prompts for it on first 401 and stores it in browser local storage. Without a
token the server logs a startup warning — set one before exposing the server
beyond a trusted LAN. Requests are body-size capped and rate limited.
