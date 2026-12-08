# DNS-test

Source of the DNS Testing Tool — a DNS resolver comparison app that runs
server-side RFC 8484 (DNS-over-HTTPS) test jobs against 31 public resolver
endpoints and scores them on privacy and threat blocking.

- `client/` — React front end (leaderboard, per-resolver detail)
- `server/` — actions + the DoH test runner (queued jobs, token-bucket
  pacing, SSRF guards)
- `drizzle/` — schema migrations
- `DATA-PLAN.md` — data model and scoring notes

Scoring (v3): Privacy = clamp(35×malware + 25×ads + 25×trackers + 5×NRD +
DNSSEC pts − overblock − error, 0, 100); Threats = clamp(75×malware +
15×NRD + DNSSEC pts − penalties, 0, 100).

This repo is the code home for the tool; the live app runs as a Muse Space
(`dns-testing-tool`). Runtime data (app.db) is not tracked here.
