# DNS-test

A standalone DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool that tests 31 public resolver endpoints (including all HaGeZi tiers via Control D, AdGuard, Cloudflare, CleanBrowsing, OpenDNS, Quad9, DNS4EU, and Google) plus custom DoH endpoints, scoring them on privacy and threat blocking.

## Quick Start

Requires [Bun](https://bun.sh) 1.2+.

```bash
bun install
bun run build
bun run start
```

Open `http://localhost:3000`. On first run, the server automatically creates `app.db`, applies all Drizzle SQL migrations in `drizzle/`, and seeds initial benchmark results from `data.json`.

### Scripts

- `bun run dev` — Build the client and run the server in watch mode
- `bun run start` — Start the production server on `PORT` (default `3000`)
- `bun run build` — Build both client (`client/dist/`) and server (`server/dist/`)
- `bun run build:client -- --pages` — Build client and sync static snapshot to root `index.html` + `assets/` for GitHub Pages
- `bun run typecheck` — Typecheck both server and client TypeScript projects
- `bun test` — Run unit and integration tests

## Architecture

- `shared/types.ts` — Shared Zod schemas and TypeScript types
- `server/src/` — Standalone Bun HTTP server + SQLite/Drizzle persistence + DoH test runner:
  - `index.ts` — HTTP server (`/api/actions/:name`, `/actions`, `/api/health`, static client hosting)
  - `db.ts` & `schema.ts` — SQLite (WAL mode) + Drizzle migrations + `data.json` first-boot seeding
  - `data/catalog.ts` — 31 public resolvers, curated domain sets, legacy baseline
  - `security/ssrf.ts` — Hardened SSRF guard (HTTPS/443, IPv4/IPv6 CIDR & mapped-IP checks, RFC 1035 domain normalization)
  - `dns/wire.ts` & `dns/doh.ts` — RFC 1035/8484/6891/8914/5001 wire codec + bounded-stream DoH transport
  - `engine/pacer.ts` — Token-bucket + AIMD pacer, latency quiet lock, `FastEngine`
  - `samples/store.ts` — 4 MB reservoir sampling, dual-control validation, immutable snapshots
  - `scoring/score.ts` — Scoring v3 (Privacy & Threats tracks), ordered response classifier, REFUSED canary
  - `runner/suites.ts` & `runner/execute.ts` — Precision/bulk suites, 23-probe latency split, DNSSEC, AAAA
  - `queue/scheduler.ts` — Persistent SQLite 2-worker queue with host-group interleaving and circuit breaker
  - `actions.ts` — Typed RPC action registry
- `client/src/` — React 19 + TanStack Query UI (Leaderboard, Providers & Custom, Run History & Diff, Sample Sets, Methodology) with automatic read-only `data.json` fallback on static hosts.

## Scoring (v3)

- **Privacy track:** `clamp(35×malware + 25×ads + 25×trackers + 5×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- **Threats track:** `clamp(75×malware + 15×NRD + DNSSEC − Overblock − Errors, 0, 100)`
- Latency is measured in a dedicated 23-probe phase (connect, cached, warm repeat, uncached, NSID PoP) and reported as informational (0 points).
