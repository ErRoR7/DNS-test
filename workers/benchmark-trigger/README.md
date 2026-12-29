# Benchmark Trigger Worker

Triggers `.github/workflows/refresh-benchmark.yml` every day at **11:00 UTC** (**3:00 AM PST** / **4:00 AM PDT**) using a Cloudflare Cron Trigger so daily snapshots aren't delayed by GitHub Actions' scheduler queue.

GitHub Actions' built-in schedule stays enabled as a **fallback** (`cron: "17 19 * * *"`, 19:17 UTC): on scheduled runs, a fast `gate` job checks the newest `created_at` timestamp in `data.json` and **skips** the benchmark unless the last snapshot is **≥ 40 hours old** (i.e., Cloudflare missed a day or two). Dispatches from this Worker (and manual runs) always run unconditionally.

## Setup

### 1. Create a minimal GitHub token
1. Go to **GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Set **Repository access** to **Only select repositories → `ErRoR7/DNS-test`**.
3. Under **Repository permissions**, grant **Actions: Read and write** (leave everything else as *No access*).
4. Copy the generated token (you'll store it only in Cloudflare Worker secrets, never in git).

### 2. Deploy the Worker

**Option A — Wrangler CLI**
```bash
cd workers/benchmark-trigger
npx wrangler login
npx wrangler secret put GITHUB_TOKEN
npx wrangler deploy
```

**Option B — Cloudflare Dashboard (no CLI needed)**
1. **Workers & Pages → Create → Create Worker**, name it `dns-test-benchmark-trigger`, and deploy the placeholder.
2. **Edit code**, paste the contents of `index.js`, and **Deploy**.
3. **Settings → Variables and Secrets → Add** (type: **Secret**): `GITHUB_TOKEN` = your fine-grained token.
4. **Settings → Trigger Events → Add Cron Trigger**: `0 11 * * *`.

### 3. Verify
- Test locally with `npx wrangler dev --test-scheduled` and curl `/cdn-cgi/local/scheduled`, or inspect live runs under **Cloudflare → Workers & Pages → `dns-test-benchmark-trigger` → Settings → Trigger Events → View events**.
- Confirm a new `workflow_dispatch` run appears under **GitHub → Actions → Refresh DNS Benchmark Snapshot**.
- Public HTTP requests to the Worker URL intentionally return `405 Method Not Allowed` so it cannot be triggered externally.

## Adjusting the fallback threshold
Change `FALLBACK_MAX_AGE_HOURS` in `.github/workflows/refresh-benchmark.yml` (default `40` hours).
- If Cloudflare succeeds every day at `11:00 UTC`, GitHub's `19:17 UTC` check sees an ~8h-old snapshot and skips in seconds.
- If Cloudflare misses 1 day (`~32h` old at the next check), it still waits.
- If Cloudflare misses 2 consecutive days (`~56h` old), GitHub's fallback runs automatically.
