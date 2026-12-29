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
const MAX_RETRY_AFTER_MS = 30_000;
const MAX_ATTEMPTS = 2;
const SAFE_SEGMENT = /^[A-Za-z0-9._-]+$/;

function isRetryableStatus(status) {
  return status === 429 || (status >= 500 && status <= 599);
}

function asTrimmedString(val, fallback) {
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : fallback;
}

function readConfig(env) {
  const token = typeof env?.GITHUB_TOKEN === "string" ? env.GITHUB_TOKEN.trim() : "";
  if (!token) {
    throw new Error("Missing GITHUB_TOKEN Worker secret");
  }
  const owner = asTrimmedString(env?.GITHUB_OWNER, "ErRoR7");
  const repo = asTrimmedString(env?.GITHUB_REPO, "DNS-test");
  const workflow = asTrimmedString(env?.GITHUB_WORKFLOW, "refresh-benchmark.yml");
  const ref = asTrimmedString(env?.GITHUB_REF, "main");

  for (const [name, value] of [
    ["GITHUB_OWNER", owner],
    ["GITHUB_REPO", repo],
    ["GITHUB_WORKFLOW", workflow],
  ]) {
    if (!SAFE_SEGMENT.test(value) || value === "." || value === "..") {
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

function parseRetryAfterMs(headerVal, fallbackMs) {
  if (!headerVal) return fallbackMs;
  const secs = Number(headerVal);
  if (Number.isFinite(secs) && secs >= 0) {
    return Math.min(Math.round(secs * 1000), MAX_RETRY_AFTER_MS);
  }
  const when = Date.parse(headerVal);
  if (Number.isFinite(when)) {
    return Math.min(Math.max(0, when - Date.now()), MAX_RETRY_AFTER_MS);
  }
  return fallbackMs;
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
    let waitMs = retryDelayMs;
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

      if (res.ok) {
        try { await res.body?.cancel(); } catch { /* ignore */ }
        return { ok: true, status: res.status, attempts: attempt, url, ref };
      }

      // Scrub BEFORE slicing so a token crossing index 300 is never partially leaked.
      const detail = scrubToken(await res.text().catch(() => ""), token).slice(0, 300);
      const err = new Error(
        `GitHub workflow_dispatch failed with HTTP ${res.status}${detail ? `: ${detail}` : ""}`,
      );
      if (!isRetryableStatus(res.status)) {
        clearTimeout(timer);
        throw err;
      }
      if (attempt === MAX_ATTEMPTS) {
        lastError = err;
        break;
      }
      waitMs = parseRetryAfterMs(res.headers.get("retry-after"), retryDelayMs);
      lastError = err;
    } catch (err) {
      // Non-retryable HTTP errors already throw directly after clearTimeout.
      if (err instanceof Error && err.message.startsWith("GitHub workflow_dispatch failed with HTTP ")) {
        throw err;
      }
      const msg = scrubToken(err instanceof Error ? err.message : String(err), token);
      lastError = new Error(msg);
      if (attempt === MAX_ATTEMPTS) break;
    } finally {
      clearTimeout(timer);
    }

    await sleepImpl(waitMs);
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
        Allow: "",
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
