// Optional Cloudflare Worker CORS proxy for static GitHub Pages deployments.
// Unlocks live in-browser DoH re-runs for public resolvers that do not send
// Access-Control-Allow-Origin headers (e.g. Control D, HaGeZi, OpenDNS, CleanBrowsing).
//
// Deploy with: `npx wrangler deploy workers/doh-proxy.js --name dns-test-doh-proxy`
// Then paste the Worker URL into Lookup & Protocols -> Optional DoH CORS proxy.

const ALLOWED_HOSTS = new Set([
  "freedns.controld.com",
  "dns.adguard-dns.com",
  "family.adguard-dns.com",
  "cloudflare-dns.com",
  "security.cloudflare-dns.com",
  "family.cloudflare-dns.com",
  "doh.cleanbrowsing.org",
  "doh.opendns.com",
  "doh.familyshield.opendns.com",
  "dns.quad9.net",
  "dns10.quad9.net",
  "protective.joindns4.eu",
  "noads.joindns4.eu",
  "dns.dns4eu.eu",
  "dns.google",
]);

const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, accept",
};

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const reqUrl = new URL(request.url);
    const targetParam = reqUrl.searchParams.get("target");
    if (!targetParam) {
      return new Response(JSON.stringify({ error: "Missing ?target= DoH URL" }), {
        status: 400,
        headers: { ...CORS_HEADERS, "content-type": "application/json" },
      });
    }

    let upstream;
    try {
      upstream = new URL(targetParam);
    } catch {
      return new Response(JSON.stringify({ error: "Invalid target URL" }), {
        status: 400,
        headers: { ...CORS_HEADERS, "content-type": "application/json" },
      });
    }

    if (upstream.protocol !== "https:" || !ALLOWED_HOSTS.has(upstream.hostname.toLowerCase())) {
      return new Response(JSON.stringify({ error: "Target host is not in the public DoH allowlist" }), {
        status: 403,
        headers: { ...CORS_HEADERS, "content-type": "application/json" },
      });
    }

    // Forward remaining query parameters (e.g. ?dns=... or ?name=...&type=...)
    for (const [k, v] of reqUrl.searchParams.entries()) {
      if (k !== "target") upstream.searchParams.set(k, v);
    }

    const init = {
      method: request.method,
      headers: {
        accept: request.headers.get("accept") || "application/dns-message",
        ...(request.method === "POST"
          ? { "content-type": request.headers.get("content-type") || "application/dns-message" }
          : {}),
      },
      body: request.method === "POST" ? await request.arrayBuffer() : undefined,
      redirect: "manual",
    };

    const res = await fetch(upstream.toString(), init);
    const outHeaders = new Headers(CORS_HEADERS);
    const ct = res.headers.get("content-type");
    if (ct) outHeaders.set("content-type", ct);

    return new Response(res.body, { status: res.status, headers: outHeaders });
  },
};
