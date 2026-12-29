// Cloudflare Worker cron trigger for the daily DNS-test benchmark workflow.
// Dispatches `.github/workflows/refresh-benchmark.yml` via the GitHub REST API
// on a reliable Cloudflare Cron Trigger (11:00 UTC daily), avoiding GitHub
// Actions round-hour scheduler delays.
//
// Required Worker secret:
//   GITHUB_TOKEN — fine-grained PAT scoped to ErRoR7/DNS-test with ONLY:
//                  Actions: Read and write
//
// Optional Worker vars (configured in wrangler.toml):
//   GITHUB_OWNER    (default: "ErRoR7")
//   GITHUB_REPO     (default: "DNS-test")
//   GITHUB_WORKFLOW (default: "refresh-benchmark.yml")
//   GITHUB_REF      (default: "main")

const REQUEST_TIMEOUT_MS = 10_000;
const RETRY_DELAY_MS = 5_000;
const MAX_ATTEMPTS = 2;
const SAFE_SEGMENT = /^[A-Za-z0-9._-]+$/;

function isRetryableStatus(status) {
  return status === 429 || (status >= 500 && status <= 599);
}

function readConfig(env) {
  const token = typeof env?.GITHUB_TOKEN === "string" ? env.GITHUB_TOKEN.trim() : "";
  if (!token) {
    throw new Error("Missing GITHUB_TOKEN Worker secret");
  }
  const owner = (env?.GITHUB_OWNER || "ErRoR7").trim();
  const repo = (env?.GITHUB_REPO || "DNS-test").trim();
  const workflow = (env?.GITHUB_WORKFLOW || "refresh-benchmark.yml").trim();
  const ref = (env?.GITHUB_REF || "main").trim();

  for (const [name, value] of [
    ["GITHUB_OWNER", owner],
    ["GITHUB_REPO", repo],
    ["GITHUB_WORKFLOW", workflow],
  ]) {
    if (!SAFE_SEGMENT.test(value)) {
      throw new Error(`Invalid ${name} value`);
    }
  }
  if (!ref || ref.length > 200) {
    throw new Error("Invalid GITHUB_REF value");
  }

  return { token, owner, repo, workflow, ref };
}

function scrubToken(text, token) {
  if (!token) return text;
  return text.split(token).join("[REDACTED]");
}

/**
 * Triggers the GitHub Actions workflow via workflow_dispatch.
 * GitHub responds with 204 No Content on success.
 */
export async function dispatchWorkflow(
  env,
  {
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    retryDelayMs = RETRY_DELAY_MS,
  } = {},
) {
  const { token, owner, repo, workflow, ref } = readConfig(env);
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/actions/workflows/${encodeURIComponent(workflow)}/dispatches`;

  let lastError = null;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "User-Agent": "dns-test-benchmark-trigger/1.0",
          "X-GitHub-Api-Version": "2022-11-28",
        },
        body: JSON.stringify({ ref }),
        signal: controller.signal,
      });

      if (res.status === 204 || res.ok) {
        return { ok: true, status: res.status, attempts: attempt, url, ref };
      }

      const detail = scrubToken((await res.text().catch(() => "")).slice(0, 300), token);
      const err = new Error(
        `GitHub workflow_dispatch failed with HTTP ${res.status}${detail ? `: ${detail}` : ""}`,
      );
      if (!isRetryableStatus(res.status) || attempt === MAX_ATTEMPTS) {
        throw err;
      }
      lastError = err;
    } catch (err) {
      const msg = scrubToken(err instanceof Error ? err.message : String(err), token);
      const wrapped = new Error(msg);
      // Do not retry deterministic HTTP errors already thrown above.
      if (/^GitHub workflow_dispatch failed with HTTP (?!429\b|5\d\d\b)/.test(msg)) {
        throw wrapped;
      }
      if (attempt === MAX_ATTEMPTS) {
        throw wrapped;
      }
      lastError = wrapped;
    } finally {
      clearTimeout(timer);
    }

    await sleepImpl(retryDelayMs);
  }

  throw lastError ?? new Error("GitHub workflow_dispatch failed");
}

export default {
  async scheduled(event, env) {
    const result = await dispatchWorkflow(env);
    console.log(
      `[benchmark-trigger] cron=${event?.cron || "manual"} dispatched ${result.ref} (HTTP ${result.status}, attempt ${result.attempts})`,
    );
  },

  async fetch() {
    return new Response("Method Not Allowed — triggered by Cloudflare Cron only.\n", {
      status: 405,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
