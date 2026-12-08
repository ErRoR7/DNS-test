# DNS-test

A standalone DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool that tests 31 public resolver endpoints (including all HaGeZi tiers via Control D, AdGuard, Cloudflare, CleanBrowsing, OpenDNS, Quad9, DNS4EU, and Google) plus custom DoH endpoints, scoring them on privacy and threat blocking.

## Quick Start

Requires [Bun](https://bun.sh) 1.2+ (or Docker).

```bash
bun install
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
- **Quick Domain Lookup & Protocol Inspector**: Test any single domain (`A` / `AAAA` / `CNAME`) across all 31+ resolvers, compare DoH vs. DoT (port 853) vs. Plain TCP (port 53), and run QNAME minimization, EDNS Client Subnet (ECS), and DNSSEC `AD`-flag privacy checks.
- **Historical Trends, Comparison & Per-Domain Diff**: Interactive SVG trend charts per provider, side-by-side multi-run comparison, per-domain diffs, and shareable URL query state (`?tab=`, `?q=`, `?group=`, `?compare=`, `?run=`).
- **Real-time SSE Updates & Weekly GitHub Actions Snapshot**: Live queue/run updates over `GET /api/events` (SSE), plus a weekly scheduled + manual GitHub Actions workflow (`.github/workflows/refresh-benchmark.yml`) to refresh `data.json`.

## Scoring (v3)

- **Privacy track:** `clamp(35×malware + 25×ads + 25×trackers + 5×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **Threats track:** `clamp(75×malware + 15×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- Latency is measured in a dedicated 23-probe phase (connect, cached, warm repeat, uncached, NSID PoP) and reported as informational (0 points).
