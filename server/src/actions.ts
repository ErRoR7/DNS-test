// DNS Testing Tool — server-side DoH test runner (v2: scoring + overblocking
// + DNSSEC + CNAME-cloaking + error accounting).
//
// All tests run here, never in the browser: several DoH endpoints (notably
// Control D's) send no CORS headers and answer only in DNS wire format.
// Queries use RFC 8484 POST with Content-Type: application/dns-message and
// an EDNS OPT record so servers can return RFC 8914 Extended DNS Errors.
//
// Blocking classification — BLOCKED when: rcode NXDOMAIN, or REFUSED while
// the random-subdomain canary is alive (see checkRefusedCanary: ANY
// non-REFUSED DNS response — NOERROR or NXDOMAIN — proves the resolver
// is serving us; a random label under a non-wildcard zone legitimately
// answers NXDOMAIN), or EDE 15/16/17, or
// all A answers are sinkhole addresses (0.0.0.0, 127.0.0.1), an empty
// NOERROR answer, or all answers in OpenDNS's guide range 146.112.61.0/24.
// ERRORS (excluded from denominators, counted in error_rate): timeouts,
// SERVFAIL, EDE 18, REFUSED while the canary is down, and HTTP failures
// that survive the fast runner's retry policy. Rate-limit responses
// (HTTP 429 / rate-limit 503) are NOT errors: they are harness pacing
// faults, retried with backoff and tracked as throttle_retries (v5).
// Denominator rule: a test domain counts only if BOTH unfiltered controls
// (Cloudflare + Google) resolve it to a real address at sample-build time.

import { defineAction, z, type ActionsModule, type Ctx } from "@hatch/space-sdk";
import { and, asc, desc, eq, inArray } from "drizzle-orm";
import { privileged } from "@space/privileged";
import * as schema from "./schema";

/* ------------------------------------------------------------------ */
/* Provider catalog                                                    */
/* ------------------------------------------------------------------ */

export interface ProviderDef {
  key: string;
  label: string;
  group: "privacy" | "threats" | "unfiltered";
  dohUrl: string;
  ips: string;
  dot: string;
  note: string;
  tier?: string;
  scope: string;
  /** Upstream infrastructure owner — baseline passes interleave host
   *  groups so one operator (18 of 31 endpoints are Control D-hosted)
   *  is never hammered back-to-back from one IP (audit fix #9). */
  hostGroup: string;
}

// Display order = array order within each group: Privacy & Ad Blocking
// (HaGeZi tiers first, then Control D's other hosted community lists, then
// the filtering services), Threat Blocking Only, Unfiltered (No Blocking).
export const CATALOG: ProviderDef[] = [
  { key: "hagezi-light", label: "HaGeZi Light", group: "privacy", scope: "Ads & Trackers", tier: "~81k entries — minimal, lowest breakage", dohUrl: "https://freedns.controld.com/x-hagezi-light", ips: "76.76.2.37", dot: "x-hagezi-light.freedns.controld.com", note: "HaGeZi Multi Light via Control D. Ads, trackers, annoyances at the gentlest level." , hostGroup: "controld"},
  { key: "hagezi-normal", label: "HaGeZi Normal", group: "privacy", scope: "Ads & Trackers", tier: "~178k entries", dohUrl: "https://freedns.controld.com/x-hagezi-normal", ips: "76.76.2.40", dot: "x-hagezi-normal.freedns.controld.com", note: "HaGeZi Multi Normal via Control D." , hostGroup: "controld"},
  { key: "hagezi-pro", label: "HaGeZi Pro", group: "privacy", scope: "Ads & Trackers", tier: "~224k entries — HaGeZi's recommended default", dohUrl: "https://freedns.controld.com/x-hagezi-pro", ips: "76.76.2.41", dot: "x-hagezi-pro.freedns.controld.com", note: "HaGeZi Multi Pro via Control D. The tier HaGeZi recommends for most setups." , hostGroup: "controld"},
  { key: "hagezi-proplus", label: "HaGeZi Pro++", group: "privacy", scope: "Ads & Trackers", tier: "~240k entries", dohUrl: "https://freedns.controld.com/x-hagezi-proplus", ips: "76.76.2.42", dot: "x-hagezi-proplus.freedns.controld.com", note: "HaGeZi Multi Pro++ via Control D. Pro plus extra tracker/telemetry lists." , hostGroup: "controld"},
  { key: "hagezi-ultimate", label: "HaGeZi Ultimate", group: "privacy", scope: "Ads & Trackers", tier: "~269k entries — highest breakage risk", dohUrl: "https://freedns.controld.com/x-hagezi-ultimate", ips: "76.76.2.45", dot: "x-hagezi-ultimate.freedns.controld.com", note: "HaGeZi Multi Ultimate via Control D. Everything, including aggressive lists; expect some false positives." , hostGroup: "controld"},
  { key: "x-oisd", label: "OISD — Full (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-oisd", ips: "—", dot: "x-oisd.freedns.controld.com", note: "OISD Full community blocklist hosted by Control D: ads, malware, phishing, tracking; prioritizes functionality over blocking." , hostGroup: "controld"},
  { key: "x-oisd-basic", label: "OISD — Basic (via Control D)", group: "privacy", scope: "Ads & Trackers", dohUrl: "https://freedns.controld.com/x-oisd-basic", ips: "—", dot: "x-oisd-basic.freedns.controld.com", note: "OISD Basic community blocklist hosted by Control D: smaller variant focusing on ads and mobile app ads." , hostGroup: "controld"},
  { key: "x-stevenblack", label: "StevenBlack Unified (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-stevenblack", ips: "—", dot: "x-stevenblack.freedns.controld.com", note: "StevenBlack unified hosts community blocklist hosted by Control D: curated sources blocking adware and malware." , hostGroup: "controld"},
  { key: "x-1hosts-lite", label: "1Hosts — Lite (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-1hosts-lite", ips: "—", dot: "x-1hosts-lite.freedns.controld.com", note: "1Hosts Lite community blocklist hosted by Control D: ads, trackers, and malware, prioritizing functionality." , hostGroup: "controld"},
  { key: "x-1hosts-xtra", label: "1Hosts — Xtra (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-1hosts-xtra", ips: "—", dot: "x-1hosts-xtra.freedns.controld.com", note: "1Hosts Xtra community blocklist hosted by Control D: ads, trackers, and malware, prioritizing privacy." , hostGroup: "controld"},
  { key: "x-adguard", label: "AdGuard Filter (via Control D)", group: "privacy", scope: "Ads & Trackers", dohUrl: "https://freedns.controld.com/x-adguard", ips: "—", dot: "x-adguard.freedns.controld.com", note: "AdGuard's simplified domain-names filter, hosted as a community blocklist by Control D." , hostGroup: "controld"},
  { key: "adguard", label: "AdGuard Default", group: "privacy", scope: "All-in-One", dohUrl: "https://dns.adguard-dns.com/dns-query", ips: "94.140.14.14 · 94.140.15.15", dot: "dns.adguard-dns.com", note: "Ads + trackers + malware/phishing. Cyprus; no account, no query cap on the public endpoints." , hostGroup: "adguard"},
  { key: "adguard-family", label: "AdGuard Family", group: "privacy", scope: "Family", dohUrl: "https://family.adguard-dns.com/dns-query", ips: "94.140.14.15 · 94.140.15.16", dot: "family.adguard-dns.com", note: "AdGuard Default plus adult-content blocking and safe search." , hostGroup: "adguard"},
  { key: "controld-p2", label: "Control D — Ads & Tracking (p2)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/p2", ips: "76.76.2.2", dot: "p2.freedns.controld.com", note: "Free preset: malware + ads + trackers." , hostGroup: "controld"},
  { key: "controld-p3", label: "Control D — Ads, Tracking & Social (p3)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/p3", ips: "76.76.2.3", dot: "p3.freedns.controld.com", note: "Free preset: p2 plus social-network blocking." , hostGroup: "controld"},
  { key: "controld-family", label: "Control D — Family", group: "privacy", scope: "Family", dohUrl: "https://freedns.controld.com/family", ips: "76.76.2.4", dot: "family.freedns.controld.com", note: "Free preset: p3 plus adult content, gambling and dating." , hostGroup: "controld"},
  { key: "cloudflare-family", label: "Cloudflare Family (1.1.1.3)", group: "privacy", scope: "Family", dohUrl: "https://family.cloudflare-dns.com/dns-query", ips: "1.1.1.3 · 1.0.0.3", dot: "family.cloudflare-dns.com", note: "Security filtering plus adult-content blocking." , hostGroup: "cloudflare"},
  { key: "cleanbrowsing-family", label: "CleanBrowsing Family", group: "privacy", scope: "Family", dohUrl: "https://doh.cleanbrowsing.org/doh/family-filter/", ips: "185.228.168.168 · 185.228.169.168", dot: "family-filter-dns.cleanbrowsing.org", note: "Security filtering plus adult content, mixed content and safe search enforcement." , hostGroup: "cleanbrowsing"},
  { key: "opendns-familyshield", label: "OpenDNS FamilyShield", group: "privacy", scope: "Family", dohUrl: "https://doh.familyshield.opendns.com/dns-query", ips: "208.67.222.123 · 208.67.220.123", dot: "dns.familyshield.opendns.com", note: "OpenDNS with adult-content categories pre-blocked, no account needed." , hostGroup: "opendns"},
  { key: "hagezi-tif", label: "HaGeZi TIF", group: "threats", scope: "Security-Only", tier: "~1M entries — threats only", dohUrl: "https://freedns.controld.com/x-hagezi-tif", ips: "76.76.2.46", dot: "x-hagezi-tif.freedns.controld.com", note: "HaGeZi Threat Intelligence Feeds via Control D: malware, phishing, NRD, DGA, fake shops. Meant to run alongside a Multi tier, not instead of one." , hostGroup: "controld"},
  { key: "cloudflare-security", label: "Cloudflare Security (1.1.1.2)", group: "threats", scope: "Security-Only", dohUrl: "https://security.cloudflare-dns.com/dns-query", ips: "1.1.1.2 · 1.0.0.2", dot: "security.cloudflare-dns.com", note: "Malware/phishing filtering only; no ad or tracker blocking." , hostGroup: "cloudflare"},
  { key: "quad9", label: "Quad9", group: "threats", scope: "Security-Only", dohUrl: "https://dns.quad9.net/dns-query", ips: "9.9.9.9 · 149.112.112.112", dot: "dns.quad9.net", note: "Swiss non-profit; 20+ threat feeds, no IP logging. Malware/phishing only — never ads. Caveat: Quad9's DoH requires HTTP/2 and rejects this server's HTTP/1.1 requests (505/reset), so runs from here fail with that error instead of a score." , hostGroup: "quad9"},
  { key: "cleanbrowsing-security", label: "CleanBrowsing Security", group: "threats", scope: "Security-Only", dohUrl: "https://doh.cleanbrowsing.org/doh/security-filter/", ips: "185.228.168.9 · 185.228.169.9", dot: "security-filter-dns.cleanbrowsing.org", note: "Malware/phishing filtering only." , hostGroup: "cleanbrowsing"},
  { key: "controld-p1", label: "Control D — Malware (p1)", group: "threats", scope: "Security-Only", dohUrl: "https://freedns.controld.com/p1", ips: "76.76.2.1", dot: "p1.freedns.controld.com", note: "Free preset: malware/phishing only, plus Control D's IP-based blocking of malicious ranges. Canada (Windscribe)." , hostGroup: "controld"},
  { key: "opendns", label: "OpenDNS", group: "threats", scope: "Security-Only", dohUrl: "https://doh.opendns.com/dns-query", ips: "208.67.222.222 · 208.67.220.220", dot: "dns.opendns.com", note: "Cisco. Phishing protection by default; category filtering needs an account. Blocked queries land on its guide pages (146.112.61.0/24)." , hostGroup: "opendns"},
  { key: "dns4eu", label: "DNS4EU Protective", group: "threats", scope: "All-in-One", dohUrl: "https://dns.dns4eu.eu/dns-query", ips: "86.54.11.13 · 86.54.11.213", dot: "dns.dns4eu.eu", note: "EU-funded resolver (Whalebone). Protective variant blocks malware/phishing and ads; EU jurisdiction, no-logs policy." , hostGroup: "dns4eu"},
  { key: "cloudflare", label: "Cloudflare (unfiltered)", group: "unfiltered", scope: "Control", dohUrl: "https://cloudflare-dns.com/dns-query", ips: "1.1.1.1 · 1.0.0.1", dot: "cloudflare-dns.com", note: "Control resolver — no filtering. US company; query logs deleted within 24h per its privacy policy." , hostGroup: "cloudflare"},
  { key: "google", label: "Google Public DNS", group: "unfiltered", scope: "Control", dohUrl: "https://dns.google/dns-query", ips: "8.8.8.8 · 8.8.4.4", dot: "dns.google", note: "Control resolver — no filtering. US; temporary logs ~24–48h, permanent logs anonymized per Google." , hostGroup: "google"},
  { key: "quad9-unfiltered", label: "Quad9 Unfiltered", group: "unfiltered", scope: "Control", dohUrl: "https://dns10.quad9.net/dns-query", ips: "9.9.9.10 · 149.112.112.10", dot: "dns10.quad9.net", note: "Quad9 with no threat filtering (still DNSSEC-validating). Same HTTP/2 caveat as Quad9 from this server." , hostGroup: "quad9"},
  { key: "controld-p0", label: "Control D — Unfiltered (p0)", group: "unfiltered", scope: "Control", dohUrl: "https://freedns.controld.com/p0", ips: "76.76.2.0 · 76.76.10.0", dot: "p0.freedns.controld.com", note: "Free preset: no filtering at all — Control D as a plain resolver. Canada (Windscribe)." , hostGroup: "controld"},
  { key: "controld-uncensored", label: "Control D — Uncensored", group: "unfiltered", scope: "Control", dohUrl: "https://freedns.controld.com/uncensored", ips: "76.76.2.5 · 76.76.10.5", dot: "uncensored.freedns.controld.com", note: "Free 'Advanced' preset: blocks nothing; unblocks domains censored in various countries. Canada (Windscribe)." , hostGroup: "controld"},
];

// The whole Unfiltered group is reference-only: no composite score.
const CONTROL_KEYS = new Set(["cloudflare", "google", "quad9-unfiltered", "controld-p0", "controld-uncensored"]);

/* ------------------------------------------------------------------ */
/* Curated sets                                                        */
/* ------------------------------------------------------------------ */

const ADS_DOMAINS = [
  "ad.doubleclick.net", "pagead2.googlesyndication.com", "ads.pubmatic.com", "trc.taboola.com",
  "ads.outbrain.com", "securepubads.g.doubleclick.net", "ads.amazon.com", "adservice.google.com",
  "ads.yahoo.com", "ads.reddit.com", "ads.tiktok.com", "ads.pinterest.com", "adnxs.com", "adsrvr.org",
  "ads.criteo.com", "static.criteo.net", "ads.rubiconproject.com", "ib.adnxs.com", "secure.adnxs.com",
  "s.moatads.com", "adsafeprotected.com", "a.adsafeprotected.com", "cdn.adsafeprotected.com",
  "ads.amazon-adsystem.com", "amazon-adsystem.com", "ads.smartadserver.com", "www.smartadserver.com",
  "ads.adform.com", "adx.adform.net", "ads.yieldmo.com", "ads.sharethrough.com", "ads.gumgum.com",
  "ads.triplelift.com", "as.casalemedia.com", "ads.contextweb.com", "ads.sovrn.com", "ads.33across.com",
  "ads.bidswitch.net", "ads.asymptotic.com", "ads.indexww.com", "ads.openx.net", "ads.lijit.com",
  "ads.magnite.com", "ads.pubmatic.com", "ads.themoneytizer.com", "ads.viralize.com", "ads.aerserv.com",
  "ads.inmobi.com", "ads.startappservice.com", "ads.mopub.com", "ads.flurry.com", "ads.vungle.com",
  "www.googleadservices.com", "tpc.googlesyndication.com", "adclick.g.doubleclick.net",
  "ads.bing.com", "ads.linkedin.com", "ad.atdmt.com", "ads.atdmt.com", "bs.serving-sys.com",
  "ads.media.net", "ads.primis.tech", "ads.stickyadstv.com", "ads.undertone.com", "ads.zedo.com",
  "ads.adaptv.advertising.com", "ads.yahoo.com", "adserver.adtech.de", "ads.adfox.ru",
  // Expansion for the v3 sample targets (ads/trackers ≥100 validated):
  // more long-lived ad-network endpoints, all control-validated at
  // sample-build time — dead ones drop out of the set automatically.
  "pagead2.googleadservices.com", "partner.googleadservices.com", "www.googletagservices.com",
  "ads.google.com", "ad.doubleclick.net", "cm.g.doubleclick.net", "pubads.g.doubleclick.net",
  "securepubads.g.doubleclick.com", "ads.us.criteo.com", "dis.criteo.com", "static.criteo.com",
  "gum.criteo.com", "ads.openx.com", "ox-d.openx.net", "ads.pubmatic.com", "image6.pubmatic.com",
  "hbopenbid.pubmatic.com", "ads.rubiconproject.com", "fastlane.rubiconproject.com",
  "pixel.rubiconproject.com", "ads.yahoo.com", "udc.yahoo.com", "adtech.yahooinc.com",
  "ads.amazon.com", "aax.amazon-adsystem.com", "s.amazon-adsystem.com", "fls-na.amazon-adsystem.com",
  "ads-api.twitter.com", "ads-api.tiktok.com", "ads-sg.tiktok.com", "ads.facebook.com",
  "ads.instagram.com", "ads.linkedin.com", "ads.pinterest.com", "ads.reddit.com",
  "ads.snapchat.com", "tr6.snapchat.com", "ads.spotify.com", "ads.twitch.tv",
  "ads.hulu.com", "ads.netflix.com", "ads.paramount.com", "ads.nbcuni.com",
  "ads.fox.com", "ads.cnn.com", "ads.nytimes.com", "ads.washingtonpost.com",
  "ads.theguardian.com", "ads.bbc.com", "ads.reuters.com", "ads.bloomberg.com",
  "ads.wsj.com", "ads.forbes.com", "ads.businessinsider.com", "ads.buzzfeed.com",
  "ads.vice.com", "ads.voxmedia.com", "ads.meredith.com", "ads.hearst.com",
  "ads.conde.com", "ads.ziffdavis.com", "ads.futureplc.com", "ads.valnetinc.com",
  "ads.taboola.com", "cdn.taboola.com", "trc.taboola.com", "api.taboola.com",
  "widgets.outbrain.com", "odb.outbrain.com", "ads.outbrain.com", "log.outbrainimg.com",
  "ads.sharethrough.com", "btloader.com", "ads.gumgum.com", "ads.triplelift.com",
  "ads.33across.com", "ads.sovrn.com", "ap.lijit.com", "ads.indexexchange.com",
  "ads.smartadserver.com", "ww1097.smartadserver.com", "ads.adform.com", "s1.adform.net",
  "ads.yieldmo.com", "ads.contextweb.com", "ads.bidswitch.net", "ads.asymptotic.com",
  "ads.magnite.com", "ads.springserve.com", "ads.xandr.com", "ads.appnexus.com",
];

const TRACKER_DOMAINS = [
  "www.google-analytics.com", "connect.facebook.net", "sb.scorecardresearch.com", "script.hotjar.com",
  "edge.fullstory.com", "static.ads-twitter.com", "analytics.tiktok.com", "bat.bing.com",
  "px.ads.linkedin.com", "tags.tiqcdn.com", "cdn.segment.com", "api.mixpanel.com", "mc.yandex.ru",
  "matomo.cloud", "api.amplitude.com", "cdn.amplitude.com", "js.hs-analytics.net", "track.hubspot.com",
  "www.clarity.ms", "scripts.clarity.ms", "c.clarity.ms", "cdn.heapanalytics.com", "heapanalytics.com",
  "cdn.logrocket.io", "r.logrocket.io", "cdn.smartlook.com", "web-sdk.smartlook.com", "mouseflow.com",
  "cdn.mouseflow.com", "cdn.luckyorange.com", "w1.luckyorange.com", "d10lpsik1i8c69.cloudfront.net",
  "static.crazyegg.com", "script.crazyegg.com", "cdn.quantserve.com", "pixel.quantserve.com",
  "edge.simplifi.net", "tag.getdrip.com", "analytics.twitter.com", "ct.pinterest.com",
  "tr.snapchat.com", "sc-static.net", "analytics.snapchat.com", "bat.r.msn.com", "c.bing.com",
  "s.pinimg.com", "api.segment.io", "tracking.newrelic.com",
  "bam.nr-data.net", "js-agent.newrelic.com", "sessions.bugsnag.com", "notify.bugsnag.com",
  // v3 expansion (trackers ≥100 validated target).
  "www.googletagmanager.com", "www.google-analytics.com", "ssl.google-analytics.com",
  "analytics.google.com", "gtag.google.com", "connect.facebook.net",
  "graph.facebook.com", "an.facebook.com", "px.ads.linkedin.com", "snap.licdn.com",
  "analytics.twitter.com", "static.ads-twitter.com", "ads-api.twitter.com",
  "analytics.tiktok.com", "analytics-sg.tiktok.com", "ads-api.tiktok.com",
  "bat.bing.com", "bat.r.msn.com", "c.bing.com", "clarity.ms", "www.clarity.ms",
  "scripts.clarity.ms", "c.clarity.ms", "edge.fullstory.com", "rs.fullstory.com",
  "script.hotjar.com", "static.hotjar.com", "insights.hotjar.com", "cdn.mouseflow.com",
  "cdn.logrocket.com", "cdn.lr-ingest.io", "cdn.heapanalytics.com", "cdn.smartlook.com",
  "cdn.luckyorange.com", "cdn.crazyegg.com", "cdn.quantserve.com", "pixel.quantserve.com",
  "scorecardresearch.com", "sb.scorecardresearch.com", "cdn.segment.com", "api.segment.io",
  "api.mixpanel.com", "cdn.mxpnl.com", "api.amplitude.com", "cdn.amplitude.com",
  "mc.yandex.ru", "mc.yandex.com", "matomo.cloud", "cdn.matomo.cloud",
  "js.hs-analytics.net", "js.hsforms.net", "track.hubspot.com", "api.hubapi.com",
  "tags.tiqcdn.com", "tags-eu.tiqcdn.com", "cdn.optimizely.com", "logx.optimizely.com",
  "cdn.branch.io", "api2.branch.io", "cdn.attn.tv", "events.attn.tv",
  "cdn.shopify.com", "monorail-edge.shopifysvc.com", "cdn.paddle.com", "checkout.paddle.com",
  "js.stripe.com", "m.stripe.network", "cdn.pendo.io", "app.pendo.io",
  "cdn.intercom.io", "widget.intercom.io", "api-iam.intercom.io", "cdn.zendesk.com",
  "static.zdassets.com", "cdn.drift.com", "js.driftt.com", "cdn.crisp.chat",
  "client.crisp.chat", "cdn.livechatinc.com", "api.livechatinc.com", "cdn.tawk.to",
  "embed.tawk.to", "cdn.userlike.com", "cdn.freshworks.com", "cdn.olark.com",
  "cdn.sentry.io", "browser.sentry-cdn.com", "cdn.rollbar.com", "cdn.trackjs.com",
  "cdn.airbrake.io", "cdn.raygun.io", "cdn.honeybadger.io", "cdn.datadoghq.com",
  "browser-intake-datadoghq.com", "cdn.splunk.com", "cdn.loggly.com", "cdn.papertrail.com",
];

// Overblocking Tier-1: core services that must always resolve.
const OVERBLOCK_TIER1 = [
  "github.com", "apple.com", "icloud.com", "login.microsoftonline.com", "accounts.google.com",
  "stripe.com", "paypal.com", "amazon.com", "netflix.com", "spotify.com", "zoom.us", "slack.com",
  "dropbox.com", "en.wikipedia.org", "openai.com", "whatsapp.com", "chase.com", "wellsfargo.com",
  "cdn.jsdelivr.net", "registry.npmjs.org", "pypi.org", "login.live.com", "id.apple.com",
  "outlook.office365.com", "teams.microsoft.com",
];

// Overblocking Tier-2: legitimate services aggressive lists sometimes break.
const OVERBLOCK_TIER2 = [
  "s.youtube.com", "t.co", "bit.ly", "lnkd.in", "ow.ly", "buff.ly", "dl.google.com",
  "update.googleapis.com", "play.googleapis.com", "apps.apple.com", "support.apple.com",
  "answers.microsoft.com", "help.netflix.com", "community.spotify.com", "status.slack.com",
  "a.co", "amzn.to", "youtu.be", "fb.watch", "ig.me", "wa.me", "ocsp.digicert.com",
  "crl.sectigo.com", "ocsp.int-x3.letsencrypt.org", "sentry.io",
];

// CNAME-cloaking candidates: verified at sample-build time against tracker targets.
const CNAME_CANDIDATES = [
  "metrics.fidelity.com", "metrics.starbucks.com", "analytics.cvs.com", "metrics.walmart.com",
  "analytics.target.com", "metrics.bestbuy.com", "analytics.homedepot.com", "metrics.lowes.com",
  "analytics.macys.com", "metrics.nordstrom.com", "analytics.kohls.com", "metrics.gap.com",
  "analytics.nike.com", "metrics.adidas.com",
  // Expanded corpus (audit fix #11): every candidate is verified live
  // against both controls at sample-build time — only pairs that still
  // CNAME to a known tracker target enter the set, so unverifiable
  // candidates cost nothing and the set grows as cloaking spreads.
  "metrics.chase.com", "analytics.bankofamerica.com", "metrics.wellsfargo.com",
  "analytics.att.com", "metrics.verizon.com", "analytics.t-mobile.com",
  "metrics.comcast.com", "analytics.xfinity.com", "metrics.delta.com",
  "analytics.united.com", "metrics.aa.com", "analytics.marriott.com",
  "metrics.hilton.com", "analytics.hyatt.com", "metrics.ihg.com",
  "analytics.expedia.com", "metrics.booking.com", "analytics.airbnb.com",
  "metrics.uber.com", "analytics.lyft.com", "metrics.doordash.com",
  "analytics.instacart.com", "metrics.wayfair.com", "analytics.chewy.com",
  "metrics.petsmart.com", "analytics.petco.com", "metrics.cvs.com",
  "analytics.walgreens.com", "metrics.riteaid.com", "analytics.kroger.com",
  "metrics.safeway.com", "analytics.costco.com", "metrics.samsclub.com",
  "analytics.bjs.com", "metrics.dollargeneral.com", "analytics.familydollar.com",
  "metrics.crateandbarrel.com", "analytics.williams-sonoma.com",
  "metrics.potterybarn.com", "analytics.bedbathandbeyond.com",
  "metrics.dickssportinggoods.com", "analytics.academy.com",
  "metrics.footlocker.com", "analytics.finishline.com", "metrics.zappos.com",
  "analytics.etsy.com", "metrics.ebay.com", "analytics.shopify.com",
  "metrics.squarespace.com", "analytics.wix.com", "metrics.godaddy.com",
  "analytics.intuit.com", "metrics.quickbooks.com", "analytics.salesforce.com",
  "metrics.adobe.com", "analytics.oracle.com", "metrics.ibm.com",
  "analytics.cisco.com", "metrics.dell.com", "analytics.hp.com",
  "metrics.lenovo.com", "analytics.samsung.com", "metrics.lg.com",
  "analytics.sony.com", "metrics.philips.com", "analytics.geappliances.com",
];
const CNAME_TRACKER_TARGETS = [
  "eulerian.net", "at-o.net", "omtrdc.net", "2o7.net", "adobedc.net", "mm7.net", "keyade.com",
  "pstats.com", "webtrends.com", "wt-eu02.net", "demdex.net", "everesttech.net", "cquotient.com",
  "rqtrk.com", "audienceinsights.io",
];

const DNSSEC_VALID = ["cloudflare.com", "internetsociety.org"];
// sigfail.verteiltesysteme.net replaces servfail.sidnlabs.nl (audit fix
// #4): servfail.* tests generic SERVFAIL propagation, sigfail is a pure
// bad-signature domain. Verified live 2026-12-04: Cloudflare (validating)
// returns SERVFAIL for it; CleanBrowsing returns NOERROR with answers —
// the CleanBrowsing DNSSEC failures are the resolver's, not the harness's.
const DNSSEC_INVALID = ["dnssec-failed.org", "bad-dnssec.wb.sidnlabs.nl", "sigfail.verteiltesysteme.net"];

/* ------------------------------------------------------------------ */
/* SSRF / egress hardening for custom DoH endpoints (audit fix #1)     */
/*                                                                     */
/* Custom endpoints are user-supplied URLs the server fetches. Rules:  */
/* https only, no URL credentials, no internal-looking hostnames, IP   */
/* literals and resolved addresses rejected when they fall in          */
/* private / loopback / link-local (incl. the cloud metadata address   */
/* 169.254.169.254) / multicast / CGNAT / ULA ranges, IPv4-mapped      */
/* IPv6 unwrapped first. Redirects are never followed (see transport), */
/* per-query timeout is 5s, DoH responses are capped at 64KB, and a    */
/* hard per-job wall-clock cap stops a tarpitting endpoint wedging     */
/* a queue worker.                                                     */
/*                                                                     */
/* Environment note: this host's egress resolver maps public hostnames */
/* into 198.18.0.0/15 (a fake-IP proxy range — verified 2026-12-04:    */
/* dns.google, cloudflare-dns.com and freedns.controld.com all resolve */
/* to 198.18.212.x), so resolved-address checks deliberately skip      */
/* 198.18/15 and 100.64/10 for DNS *names*; IP *literals* in those     */
/* ranges are still rejected outright, as are all resolved addresses   */
/* in unambiguous internal ranges. True connection-time IP pinning is  */
/* not possible with fetch (no custom dialer), so the resolved check   */
/* runs at validation time AND again at the start of every run — a     */
/* rebinding flip between the two is caught before the suite starts.  */
/* ------------------------------------------------------------------ */

function ipv4Blocked(ip: string, literal: boolean): boolean {
  const parts = ip.split(".").map(Number);
  const [a = -1, b = -1] = parts;
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  if (a === 0 || a === 10 || a === 127) return true; // this-network, private, loopback
  if (a === 169 && b === 254) return true; // link-local incl. 169.254.169.254 metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 168) return true; // private
  if (a === 192 && b === 0) return true; // 192.0.0.0/24 + 192.0.2.0/24 TEST-NET-1
  if (a === 198 && (b === 51)) return true; // TEST-NET-2 (198.51.100.0/24 covers b=51 only partially; kept simple)
  if (a >= 224) return true; // multicast + reserved
  if (literal) {
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking 198.18.0.0/15
  }
  return false;
}

function ipv6Blocked(ip: string, literal: boolean): boolean {
  const v = ip.toLowerCase();
  if (v === "::" || v === "::1") return true; // unspecified, loopback
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (mapped?.[1]) return ipv4Blocked(mapped[1], literal); // IPv4-mapped IPv6
  if (v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb")) return true; // fe80::/10 link-local
  if (v.startsWith("fc") || v.startsWith("fd")) return true; // fc00::/7 ULA
  if (v.startsWith("ff")) return true; // multicast
  if (v.startsWith("2001:db8")) return true; // documentation
  return false;
}

function ipBlocked(ip: string, literal: boolean): boolean {
  return ip.includes(":") ? ipv6Blocked(ip, literal) : ipv4Blocked(ip, literal);
}

function isIpLiteral(host: string): boolean {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":");
}

const BLOCKED_HOST_SUFFIXES = [".localhost", ".local", ".lan", ".home", ".internal", ".intranet", ".corp", ".home.arpa"];

/** Throws with a user-readable reason when a custom DoH URL is unsafe. */
async function assertSafeDohUrl(ctx: Ctx, rawUrl: string): Promise<void> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error("That is not a valid URL.");
  }
  if (u.protocol !== "https:") throw new Error("DoH endpoints must use https.");
  if (u.username || u.password) throw new Error("DoH endpoints must not embed credentials in the URL.");
  const host = u.hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) throw new Error("DoH endpoint URL has no host.");
  if (host === "localhost" || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new Error("DoH endpoints on local/internal hostnames are not allowed.");
  }
  if (isIpLiteral(host)) {
    if (ipBlocked(host, true)) throw new Error("DoH endpoints on private, loopback, link-local, or reserved IP addresses are not allowed.");
    return;
  }
  // Resolved-address check (validation + run start; see header note).
  // DNS resolution is a host capability: it runs through the privileged
  // resolveHost contract, never directly in action code.
  let addresses: string[] = [];
  try {
    const res = await ctx.executePrivileged(privileged.resolveHost, { host });
    addresses = res.addresses;
  } catch {
    throw new Error(`Could not resolve the endpoint host ${host}.`);
  }
  if (addresses.length === 0) throw new Error(`Could not resolve the endpoint host ${host}.`);
  if (addresses.every((a) => ipBlocked(a, false))) {
    throw new Error("DoH endpoint host resolves only to private, loopback, or link-local addresses — not allowed.");
  }
}

/** Simple stable hash for the enqueue dedupe key (audit fix #7). */
function hashString(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
  return (h >>> 0).toString(36);
}

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** RFC 1035 validation + punycode normalization for custom test domains. */
async function normalizeDomain(ctx: Ctx, raw: string): Promise<string | null> {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, "");
  const { ascii } = await ctx.executePrivileged(privileged.domainToAscii, { domain: cleaned });
  if (!ascii || ascii.length > 253 || !ascii.includes(".")) return null;
  const labels = ascii.split(".");
  if (labels.some((l) => !DOMAIN_LABEL.test(l))) return null;
  if (!/^[a-z]{2,}$|^[a-z0-9-]{2,}$/.test(labels[labels.length - 1] ?? "")) return null;
  return ascii;
}

async function normalizeDomainList(ctx: Ctx, raw: string[]): Promise<string[]> {
  const out: string[] = [];
  for (const d of raw) {
    const n = await normalizeDomain(ctx, d);
    if (n === null) throw new Error(`Invalid domain: ${d} — domains must be valid RFC 1035 hostnames (max 253 chars).`);
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

/** CSV formula-injection guard (audit fix #7). */
function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return s.includes(",") || s.includes('"') || s.includes("\n") ? `"${s.replace(/"/g, '""')}"` : s;
}

/* ------------------------------------------------------------------ */
/* DNS wire format (A / AAAA / CNAME, EDNS + EDE)                      */
/* ------------------------------------------------------------------ */

const QTYPE: Record<string, number> = { A: 1, CNAME: 5, AAAA: 28 };

function encodeQuery(name: string, qtype: number, opts?: { nsid?: boolean }): Uint8Array {
  const clean = name.trim().replace(/\.$/, "").toLowerCase();
  const labels = clean.split(".").filter(Boolean);
  // Latency probes may carry an EDNS NSID option (RFC 5001, code 3,
  // empty data = "identify yourself") so the resolver can report which
  // of its servers answered. 4 extra bytes of OPT RDATA when present.
  const optRdlen = opts?.nsid ? 4 : 0;
  let len = 12 + 1 + 4 + 11 + optRdlen; // header + qname + qtype/qclass + OPT record
  for (const l of labels) len += 1 + l.length;
  const buf = new Uint8Array(len);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, (Math.random() * 65536) | 0);
  dv.setUint16(2, 0x0100); // RD
  dv.setUint16(4, 1); // QDCOUNT
  dv.setUint16(10, 1); // ARCOUNT (OPT)
  let off = 12;
  for (const l of labels) {
    buf[off++] = l.length;
    for (let i = 0; i < l.length; i++) buf[off++] = l.charCodeAt(i) & 0x7f;
  }
  buf[off++] = 0;
  dv.setUint16(off, qtype);
  dv.setUint16(off + 2, 1); // IN
  off += 4;
  // OPT pseudo-record: root name, type 41, UDP size 1232, TTL 0
  buf[off++] = 0;
  dv.setUint16(off, 41);
  dv.setUint16(off + 2, 1232);
  // OPT TTL: DO bit (0x00008000) SET, CD bit lives in the header flags
  // and stays 0 — DNSSEC validation is requested, checking is enabled
  // (audit fix #4: queries use CD=0, DO=1).
  dv.setUint32(off + 4, 0x00008000);
  dv.setUint16(off + 8, optRdlen);
  if (opts?.nsid) {
    dv.setUint16(off + 10, 3); // OPTION-CODE: NSID
    dv.setUint16(off + 12, 0); // OPTION-LENGTH: 0 (request form)
  }
  return buf;
}

/** Decode an NSID payload: resolvers send either printable text (a
 *  hostname / PoP id) or opaque bytes. Text wins; otherwise hex, so
 *  the stored value is always displayable and never invented. */
function decodeNsid(buf: Uint8Array, start: number, len: number): string | null {
  if (len <= 0 || start + len > buf.length) return null;
  let printable = true;
  let s = "";
  for (let i = 0; i < len; i++) {
    const b = buf[start + i] ?? 0;
    if (b < 0x20 || b > 0x7e) { printable = false; break; }
    s += String.fromCharCode(b);
  }
  if (printable && s.trim().length > 0) return s.trim().slice(0, 120);
  let hex = "";
  for (let i = 0; i < len; i++) hex += (buf[start + i] ?? 0).toString(16).padStart(2, "0");
  return hex ? `0x${hex.slice(0, 116)}` : null;
}

function skipName(buf: Uint8Array, off: number): number {
  for (let guard = 0; guard < 128; guard++) {
    const l = buf[off];
    if (l === undefined) return off;
    if (l === 0) return off + 1;
    if ((l & 0xc0) === 0xc0) return off + 2;
    off += 1 + l;
  }
  return off;
}

function decodeName(buf: Uint8Array, off: number): string {
  const parts: string[] = [];
  let jumped = false;
  let guard = 0;
  while (guard++ < 128) {
    const l = buf[off];
    if (l === undefined) break;
    if (l === 0) break;
    if ((l & 0xc0) === 0xc0) {
      const ptr = ((l & 0x3f) << 8) | (buf[off + 1] ?? 0);
      if (!jumped) { /* first jump ends the inline name */ }
      jumped = true;
      off = ptr;
      continue;
    }
    let s = "";
    for (let i = 0; i < l; i++) s += String.fromCharCode(buf[off + 1 + i] ?? 63);
    parts.push(s);
    off += 1 + l;
  }
  return parts.join(".");
}

interface DnsAnswer {
  rcode: number;
  ips: string[];
  cnames: string[];
  ede: number[];
  /** EDNS NSID (RFC 5001) self-identification, when the resolver
   *  answered the NSID option — null is the normal case. */
  nsid: string | null;
}

function parseResponse(buf: Uint8Array): DnsAnswer {
  if (buf.length < 12) throw new Error("short DNS response");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const rcode = (buf[3] ?? 0) & 0x0f;
  const qd = dv.getUint16(4);
  const an = dv.getUint16(6);
  const ns = dv.getUint16(8);
  const ar = dv.getUint16(10);
  let off = 12;
  for (let i = 0; i < qd; i++) {
    off = skipName(buf, off);
    off += 4;
  }
  const ips: string[] = [];
  const cnames: string[] = [];
  const ede: number[] = [];
  let nsid: string | null = null;
  const total = an + ns + ar;
  for (let i = 0; i < total; i++) {
    const nameStart = off;
    off = skipName(buf, off);
    if (off + 10 > buf.length) break;
    const type = dv.getUint16(off);
    const rdlen = dv.getUint16(off + 8);
    const rdata = off + 10;
    if (i < an) {
      if (type === 1 && rdlen === 4 && rdata + 4 <= buf.length) {
        ips.push(`${buf[rdata]}.${buf[rdata + 1]}.${buf[rdata + 2]}.${buf[rdata + 3]}`);
      } else if (type === 28 && rdlen === 16 && rdata + 16 <= buf.length) {
        const groups: string[] = [];
        for (let g = 0; g < 8; g++) groups.push(dv.getUint16(rdata + g * 2).toString(16));
        ips.push(groups.join(":"));
      } else if (type === 5) {
        cnames.push(decodeName(buf, rdata));
      }
    }
    if (type === 41 && rdata + rdlen <= buf.length) {
      // OPT: walk options looking for EDE (code 15) and NSID (code 3)
      let p = rdata;
      const end = rdata + rdlen;
      while (p + 4 <= end) {
        const code = dv.getUint16(p);
        const olen = dv.getUint16(p + 2);
        if (code === 15 && olen >= 2 && p + 4 + 2 <= end) ede.push(dv.getUint16(p + 4));
        if (code === 3 && nsid === null) nsid = decodeNsid(buf, p + 4, Math.min(olen, end - (p + 4)));
        p += 4 + olen;
      }
    }
    void nameStart;
    off = rdata + rdlen;
  }
  return { rcode, ips, cnames, ede, nsid };
}

/* ------------------------------------------------------------------ */
/* DoH transport                                                       */
/* ------------------------------------------------------------------ */

const QUERY_TIMEOUT_MS = 5000;

/* Structured transport errors (speedup pass, Neon-reviewed): the fast
 * runner's retry/backoff policy must tell a rate-limit 429 from a
 * genuine 500 from a timeout, and must see Retry-After / rate-limit
 * headers. Plain-Error callers (legacy path, sample building) just read
 * .message, which keeps the exact historical text. */
export class DohError extends Error {
  kind: "http" | "timeout" | "network" | "redirect" | "oversize" | "parse";
  status?: number;
  retryAfterMs?: number;
  /** 503 carrying Retry-After or X-RateLimit-Remaining: 0. */
  rateLimitHeader = false;
  constructor(
    message: string,
    opts: { kind: DohError["kind"]; status?: number; retryAfterMs?: number; rateLimitHeader?: boolean },
  ) {
    super(message);
    this.name = "DohError";
    this.kind = opts.kind;
    this.status = opts.status;
    this.retryAfterMs = opts.retryAfterMs;
    this.rateLimitHeader = opts.rateLimitHeader ?? false;
  }
}

function parseRetryAfter(res: Response): number | undefined {
  const raw = res.headers.get("retry-after");
  if (!raw) return undefined;
  const secs = Number(raw);
  if (Number.isFinite(secs) && secs >= 0) return Math.round(secs * 1000);
  const when = Date.parse(raw);
  if (Number.isFinite(when)) return Math.max(0, when - Date.now());
  return undefined;
}

function httpError(res: Response): DohError {
  const retryAfterMs = parseRetryAfter(res);
  const rlRemaining = res.headers.get("x-ratelimit-remaining");
  return new DohError(`HTTP ${res.status}`, {
    kind: "http",
    status: res.status,
    retryAfterMs,
    rateLimitHeader: res.status === 503 && (retryAfterMs !== undefined || rlRemaining === "0"),
  });
}

async function fetchWithTimeout(url: string, init: RequestInit, ms: number): Promise<Response> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } catch (e) {
    if (e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError")) {
      throw new DohError(`request timed out after ${ms}ms`, { kind: "timeout" });
    }
    if (e instanceof DohError) throw e;
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "network" });
  } finally {
    clearTimeout(t);
  }
}

const MAX_DOH_RESPONSE_BYTES = 64 * 1024; // audit fix #1: response cap

async function dohPost(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean; freshConnection?: boolean },
): Promise<DnsAnswer> {
  const body = encodeQuery(name, qtype, { nsid: opts?.nsid });
  const headers: Record<string, string> = { "content-type": "application/dns-message", accept: "application/dns-message" };
  // Fresh-connection probe (latency phase only): "connection: close"
  // asks both ends not to pool this socket, so the timed request pays
  // a real TCP+TLS setup instead of riding the run's warm pool. This
  // runtime exposes no dialer hooks (the same limitation class as the
  // unenforceable connect/TLS timeout split), so close is the
  // strongest fresh-connection signal available through fetch.
  if (opts?.freshConnection) headers["connection"] = "close";
  const res = await fetchWithTimeout(
    url,
    {
      method: "POST",
      headers,
      body: body as unknown as ArrayBuffer,
      // Redirects are never followed: a redirect could bounce an https
      // custom endpoint to an internal http target (audit fix #1).
      redirect: "manual",
    },
    timeoutMs,
  );
  if (res.status >= 300 && res.status < 400) {
    throw new DohError(`HTTP ${res.status} redirect (not followed)`, { kind: "redirect", status: res.status });
  }
  if (!res.ok) throw httpError(res);
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > MAX_DOH_RESPONSE_BYTES) {
    throw new DohError("DoH response exceeded 64KB cap", { kind: "oversize", status: res.status });
  }
  try {
    return parseResponse(buf);
  } catch (e) {
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse", status: res.status });
  }
}

async function dohJsonGet(url: string, name: string, qtype: number, timeoutMs = QUERY_TIMEOUT_MS): Promise<DnsAnswer> {
  const sep = url.includes("?") ? "&" : "?";
  const res = await fetchWithTimeout(
    `${url}${sep}name=${encodeURIComponent(name)}&type=${qtype}`,
    { headers: { accept: "application/dns-json" }, redirect: "manual" },
    timeoutMs,
  );
  if (res.status >= 300 && res.status < 400) {
    throw new DohError(`HTTP ${res.status} redirect (not followed)`, { kind: "redirect", status: res.status });
  }
  if (!res.ok) throw httpError(res);
  const data = (await res.json()) as {
    Status?: number;
    Answer?: Array<{ type: number; data: string }>;
  };
  const ips = (data.Answer ?? []).filter((a) => a.type === qtype && (qtype === 1 || qtype === 28)).map((a) => a.data);
  const cnames = (data.Answer ?? []).filter((a) => a.type === 5).map((a) => a.data.replace(/\.$/, ""));
  return { rcode: data.Status ?? 0, ips, cnames, ede: [], nsid: null };
}

/** Legacy query path (unchanged semantics): POST wire format, one
 *  dns-json GET rescue attempt on any failure, original error wins.
 *  The optional latency-probe flags (NSID request, fresh connection)
 *  apply to the POST attempt only; the JSON rescue cannot carry
 *  either, which is fine — a rescued probe still yields a real time
 *  and simply no NSID. */
async function dohQuery(
  url: string,
  name: string,
  qtypeName: "A" | "AAAA" | "CNAME" = "A",
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean; freshConnection?: boolean },
): Promise<DnsAnswer> {
  const qtype = QTYPE[qtypeName] ?? 1;
  try {
    return await dohPost(url, name, qtype, timeoutMs, opts);
  } catch (postErr) {
    try {
      return await dohJsonGet(url, name, qtype, timeoutMs);
    } catch {
      throw postErr;
    }
  }
}

const SINKHOLES = new Set(["0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1"]);

function isSinkhole(ip: string): boolean {
  return SINKHOLES.has(ip) || ip.startsWith("146.112.61.");
}

function hasRealA(ans: DnsAnswer): boolean {
  return ans.ips.length > 0 && !ans.ips.every(isSinkhole);
}

/** Run fn over items with bounded parallelism (5) and small jitter. */
async function pooled<T, R>(items: T[], size: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length) as R[];
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const i = idx++;
      if (i > 0) await new Promise((r) => setTimeout(r, Math.random() * 30));
      out[i] = await fn(items[i] as T);
    }
  }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, () => worker()));
  return out;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/* ------------------------------------------------------------------ */
/* Fast runner (speedup pass — parameters from the Gemini Neon review  */
/* of 2026-12-04, ~/workspace/dns-compare/neon-speedup-output.md).     */
/*                                                                     */
/* Per-job caps by host group: standard 12 concurrent / 40 QPS         */
/* (burst 12); Control D 8 / 25 QPS (burst 8) + 3s cooldown between    */
/* consecutive Control D jobs (enforced by the queue scheduler).       */
/* Precision suites (overblock, CNAME, DNSSEC, AAAA) run FIRST at      */
/* concurrency 6 (DNSSEC + CNAME at 2); the four bulk suites are       */
/* flattened + shuffled into one pool at the host-group cap, so the    */
/* dead-domain straggler tail is paid once per run, not once per       */
/* suite. Total per-query timeout 4s. The 1.5s connect/TLS split is    */
/* NOT separately enforceable here: fetch exposes no dialer hooks in   */
/* this runtime (the same limitation as HTTP/2), so the 4s total      */
/* budget is the enforced bound. DoH stays POST + dns-message.         */
/*                                                                     */
/* Socket pool: Bun's fetch keeps connections alive per origin with    */
/* no documented per-host socket cap below the concurrency used here   */
/* (verified in the sandbox: a fast run sustains 12 in-flight POSTs    */
/* to one host over a warm keep-alive pool — see DATA-PLAN v5).       */
/* ------------------------------------------------------------------ */

export type RunnerConfigVersion = "legacy" | "fast";

export interface PacerCaps {
  concurrency: number;
  qps: number;
  burst: number;
}

export interface RunnerConfig {
  version: RunnerConfigVersion;
  /** Bulk-tier caps for this job's host group. */
  bulk: PacerCaps;
  /** Precision tier cap (overblock, AAAA). */
  precisionConcurrency: number;
  /** Fine precision cap (DNSSEC, CNAME). */
  fineConcurrency: number;
  queryTimeoutMs: number;
}

const LEGACY_RUNNER: RunnerConfig = {
  version: "legacy",
  bulk: { concurrency: 5, qps: Number.POSITIVE_INFINITY, burst: 5 },
  precisionConcurrency: 5,
  fineConcurrency: 5,
  queryTimeoutMs: QUERY_TIMEOUT_MS,
};

function fastRunnerFor(hostGroup: string, override?: PacerCaps | null, halfCaps = false): RunnerConfig {
  let caps: PacerCaps =
    override ?? (hostGroup === "controld" ? { concurrency: 8, qps: 25, burst: 8 } : { concurrency: 12, qps: 40, burst: 12 });
  if (halfCaps) {
    caps = {
      concurrency: Math.max(2, Math.floor(caps.concurrency / 2)),
      qps: Math.max(5, Math.floor(caps.qps / 2)),
      burst: Math.max(2, Math.floor(caps.burst / 2)),
    };
  }
  return { version: "fast", bulk: caps, precisionConcurrency: 6, fineConcurrency: 2, queryTimeoutMs: 4000 };
}

/* Latency quiet lock (Neon speedup item 4): while one run is in its
 * dedicated latency phase, every other run's pacer stops DISPATCHING
 * new queries (in-flight ones finish). Without it, the first runs of a
 * two-worker pass would measure latency under load and the last ones
 * in quiet — a systematic bias inside one baseline. */
let latencyLockOwner: symbol | null = null;

async function acquireLatencyLock(owner: symbol, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (latencyLockOwner !== null && latencyLockOwner !== owner) {
    if (Date.now() >= deadline) return false;
    await sleep(50);
  }
  latencyLockOwner = owner;
  return true;
}

function releaseLatencyLock(owner: symbol): void {
  if (latencyLockOwner === owner) latencyLockOwner = null;
}

async function waitForLatencyQuiet(owner: symbol): Promise<void> {
  while (latencyLockOwner !== null && latencyLockOwner !== owner) await sleep(40);
}

export interface RunThrottleStats {
  throttleRetries: number;
  throttleEvents: number;
  unrecovered429: number;
  finalQueries: number;
  trippedBreaker: boolean;
  endedAtFloor: boolean;
}

/** Thrown by a fast run whose unrecovered rate-limit share exceeded 5%:
 *  the run is NOT scored; the queue worker re-queues it once at
 *  reduced speed (abort guard, Neon speedup item 3). */
export class ThrottledAbortError extends Error {
  stats: RunThrottleStats;
  constructor(message: string, stats: RunThrottleStats) {
    super(message);
    this.name = "ThrottledAbortError";
    this.stats = stats;
  }
}

/**
 * Per-run pacer: token-bucket QPS cap + AIMD adaptation + throttle
 * bookkeeping. Rate limiting is a HARNESS pacing fault, never a
 * resolver error: throttle retries are tracked separately and a query
 * that succeeds on retry never touches the scored error rate.
 */
class RunPacer {
  readonly owner = Symbol("run");
  effConcurrency: number;
  effQps: number;
  throttleRetries = 0;
  throttleEvents = 0;
  unrecovered429 = 0;
  finalQueries = 0;
  trippedBreaker = false;
  private tokens: number;
  private lastRefill = Date.now();
  private pauseUntil = 0;
  private cleanStreak = 0;
  private cleanResponses = 0;
  private throttleAt: number[] = [];
  private ambiguousAt: number[] = [];

  constructor(private caps: PacerCaps) {
    this.effConcurrency = caps.concurrency;
    this.effQps = caps.qps;
    this.tokens = caps.burst;
  }

  stats(): RunThrottleStats {
    return {
      throttleRetries: this.throttleRetries,
      throttleEvents: this.throttleEvents,
      unrecovered429: this.unrecovered429,
      finalQueries: this.finalQueries,
      trippedBreaker: this.trippedBreaker,
      endedAtFloor: this.effConcurrency <= 2 && this.caps.concurrency > 2,
    };
  }

  maxInFlight(tierCap: number): number {
    return Math.max(1, Math.min(tierCap, this.effConcurrency));
  }

  /** Gate every dispatch: latency quiet lock, AIMD pause, token bucket. */
  async acquire(): Promise<void> {
    for (;;) {
      await waitForLatencyQuiet(this.owner);
      const now = Date.now();
      const elapsed = (now - this.lastRefill) / 1000;
      if (elapsed > 0) {
        this.tokens = Math.min(this.caps.burst, this.tokens + elapsed * this.effQps);
        this.lastRefill = now;
      }
      const pauseWait = this.pauseUntil - now;
      if (pauseWait <= 0 && this.tokens >= 1) {
        this.tokens -= 1;
        return;
      }
      const tokenWait = this.tokens >= 1 ? 0 : ((1 - this.tokens) / this.effQps) * 1000;
      await sleep(Math.min(Math.max(pauseWait, tokenWait, 5), 100));
    }
  }

  private applyAimdBackoff(pauseMs: number): void {
    this.cleanStreak = 0;
    this.effConcurrency = Math.max(2, Math.floor(this.effConcurrency / 2));
    this.effQps = Math.max(5, this.effQps / 2);
    this.pauseUntil = Math.max(this.pauseUntil, Date.now() + pauseMs);
  }

  /** One rate-limit response was seen (429 or rate-limit 503). */
  onThrottle(retryAfterMs?: number): void {
    this.throttleEvents++;
    const now = Date.now();
    this.throttleAt.push(now);
    this.throttleAt = this.throttleAt.filter((t) => now - t < 15000);
    if (this.throttleAt.length >= 10) this.trippedBreaker = true;
    const pause = retryAfterMs !== undefined && retryAfterMs > 0 ? Math.min(retryAfterMs, 15000) : 2000;
    this.applyAimdBackoff(pause);
  }

  /**
   * Ambiguous failure (503 without rate-limit headers, or a connection
   * reset). Returns true when it completes a burst pattern — ≥3 such
   * failures within 2s on a previously healthy run — which the caller
   * then treats as a rate-limit signal for THIS query (earlier ones
   * already recorded as genuine errors stand).
   */
  onAmbiguousFailure(): boolean {
    const now = Date.now();
    this.ambiguousAt.push(now);
    this.ambiguousAt = this.ambiguousAt.filter((t) => now - t < 2000);
    if (this.ambiguousAt.length >= 3 && this.cleanResponses >= 10) {
      this.applyAimdBackoff(2000);
      return true;
    }
    return false;
  }

  onCleanResponse(): void {
    this.cleanResponses++;
    this.cleanStreak++;
    if (this.cleanStreak >= 40) {
      this.cleanStreak = 0;
      if (this.effConcurrency < this.caps.concurrency) this.effConcurrency += 1;
      if (this.effQps < this.caps.qps) this.effQps = Math.min(this.caps.qps, this.effQps * 1.2);
    }
  }
}

function isRateLimitSignal(e: DohError): boolean {
  return e.kind === "http" && (e.status === 429 || (e.status === 503 && e.rateLimitHeader));
}

function isAmbiguousFailure(e: DohError): boolean {
  return e.kind === "network" || (e.kind === "http" && e.status === 503 && !e.rateLimitHeader);
}

const THROTTLE_BACKOFF_MS = [1000, 2500, 6000];

function jittered(ms: number, pct: number): number {
  return Math.round(ms * (1 + (Math.random() * 2 - 1) * pct));
}

/**
 * Fast-engine query: one logical DoH query with the full retry policy.
 *  - Rate-limit signals: Retry-After honored (cap 15s) or full-jitter
 *    backoff 1.0s → 2.5s → 6.0s (±30%), max 3 retries; success on
 *    retry is NOT an error. Exhaustion counts one unrecovered 429.
 *  - HTTP 500/502/504 without rate-limit headers: 1 retry after
 *    1000ms ±20%, then a final error.
 *  - Timeout: no retry, final error.
 *  - Anything else: one dns-json GET rescue (the legacy fallback),
 *    then a final error carrying the POST failure's message.
 * Throws DohError on final failure; returns the DNS answer otherwise
 * (SERVFAIL/REFUSED answers are returned — the category layer retries
 * those once at the rcode level, where classification context lives).
 */
class FastEngine {
  readonly pacer: RunPacer;
  constructor(
    private dohUrl: string,
    caps: PacerCaps,
    private timeoutMs: number,
  ) {
    this.pacer = new RunPacer(caps);
  }

  async query(name: string, qtypeName: "A" | "AAAA" | "CNAME" = "A"): Promise<DnsAnswer> {
    const qtype = QTYPE[qtypeName] ?? 1;
    let throttleAttempts = 0;
    let serverRetried = false;
    let rescued = false;
    for (;;) {
      try {
        const ans = await dohPost(this.dohUrl, name, qtype, this.timeoutMs);
        this.pacer.onCleanResponse();
        this.pacer.finalQueries++;
        return ans;
      } catch (raw) {
        const e = raw instanceof DohError ? raw : new DohError(raw instanceof Error ? raw.message : String(raw), { kind: "network" });
        if (isRateLimitSignal(e) || (isAmbiguousFailure(e) && this.pacer.onAmbiguousFailure())) {
          if (throttleAttempts < 3) {
            throttleAttempts++;
            this.pacer.throttleRetries++;
            this.pacer.onThrottle(e.retryAfterMs);
            const delay =
              e.retryAfterMs !== undefined && e.retryAfterMs > 0
                ? Math.min(e.retryAfterMs, 15000)
                : jittered(THROTTLE_BACKOFF_MS[throttleAttempts - 1] ?? 6000, 0.3);
            await sleep(delay);
            continue;
          }
          this.pacer.throttleEvents++;
          this.pacer.unrecovered429++;
          this.pacer.finalQueries++;
          throw e;
        }
        if (e.kind === "http" && (e.status === 500 || e.status === 502 || e.status === 504)) {
          if (!serverRetried) {
            serverRetried = true;
            await sleep(jittered(1000, 0.2));
            continue;
          }
          this.pacer.finalQueries++;
          throw e;
        }
        if (e.kind === "timeout") {
          this.pacer.finalQueries++;
          throw e;
        }
        if (!rescued) {
          rescued = true;
          try {
            const ans = await dohJsonGet(this.dohUrl, name, qtype, this.timeoutMs);
            this.pacer.onCleanResponse();
            this.pacer.finalQueries++;
            return ans;
          } catch {
            this.pacer.finalQueries++;
            throw e;
          }
        }
        this.pacer.finalQueries++;
        throw e;
      }
    }
  }
}

/**
 * Pool with a DYNAMIC in-flight cap and a per-dispatch gate (the
 * pacer). fn must not throw (callers catch per item, as testCategory
 * does); a throwing fn resolves that slot as undefined-guarded by the
 * caller's own handling.
 */
async function pooledDynamic<T, R>(
  items: T[],
  control: { maxInFlight: () => number; beforeDispatch: () => Promise<void> },
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out = new Array(items.length) as R[];
  const total = items.length;
  if (total === 0) return out;
  let next = 0;
  let inFlight = 0;
  let settled = 0;
  await new Promise<void>((resolve) => {
    let pumping = false;
    const pump = async (): Promise<void> => {
      if (pumping) return;
      pumping = true;
      try {
        while (next < total && inFlight < control.maxInFlight()) {
          await control.beforeDispatch();
          if (next >= total || inFlight >= control.maxInFlight()) break;
          const i = next++;
          inFlight++;
          void fn(items[i] as T)
            .then((r) => {
              out[i] = r;
            })
            .catch(() => {
              /* fn contract: per-item errors are handled inside fn */
            })
            .finally(() => {
              inFlight--;
              settled++;
              if (settled >= total) resolve();
              else void pump();
            });
        }
      } finally {
        pumping = false;
      }
    };
    void pump();
  });
  return out;
}

/* ------------------------------------------------------------------ */
/* Sample sets                                                         */
/* ------------------------------------------------------------------ */

const PHISHING_URL = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt";
const CERTPL_URL = "https://hole.cert.pl/domains/v2/domains.txt";
const OPENPHISH_URL = "https://openphish.com/feed.txt";
const NRD_URL = "https://raw.githubusercontent.com/hagezi/nrd/main/domains/nrd7.txt";
// Malware/C2 source: the Blocklist Project malware list (hosts format).
// It replaces the maltrail static trails, whose per-family files were
// removed when maltrail restructured its repo (verified 2026-12-04:
// trails/static/malware/*.txt all return 404, so the old source had
// been silently contributing zero domains).
const C2_HOSTS_URL = "https://blocklistproject.github.io/Lists/malware.txt";
// Ads/trackers community test corpora (v8, sample sources used by the
// DNS.ULTIMATE benchmark panel): d3ward's toolz test hosts (ad +
// tracker domains assembled to test blockers) and WindowsSpyBlocker's
// telemetry hosts. Both are hosts-format files; both flow through the
// same reservoir sampling + dual-control validation + provenance
// tagging as every other feed.
const D3WARD_URL = "https://raw.githubusercontent.com/d3ward/toolz/master/src/d3host.txt";
const WSB_URL = "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt";

const MALWARE_SAMPLE = 520; // v3: target ≥200 validated (phishing domains die fast)
const NRD_SAMPLE = 170; // v3: target ≥100 validated
const SAMPLE_MAX_AGE_MS = 24 * 3600 * 1000;
const EXPECTED_CATEGORIES = ["ads", "trackers", "malware", "nrd", "overblock1", "overblock2", "cname"];

function spreadSample(lines: string[], n: number): string[] {
  if (lines.length <= n) return [...lines];
  const out: string[] = [];
  const step = lines.length / n;
  for (let i = 0; i < n; i++) {
    const line = lines[Math.floor(i * step + step / 2)];
    if (line) out.push(line);
  }
  return [...new Set(out)];
}

/* ------------------------------------------------------------------ */
/* Reservoir sampling for large feeds (Neon rebuild v7)                */
/*                                                                     */
/* The malware and NRD feeds are multi-megabyte / multi-million-line */
/* files (Blocklist Project ~2.6M lines, HaGeZi NRD7 ~2.4M lines,    */
/* Phishing.Database ~11MB). Downloading them whole and taking the   */
/* head — or even an evenly-spaced spread after a full download —    */
/* wastes memory and, for the head case, biases the corpus to the    */
/* feed's first pages. Instead we STREAM the body with a ~4MB byte   */
/* cap and apply Vitter reservoir sampling on the fly: every valid   */
/* domain seen in the streamed prefix has an equal chance of ending  */
/* up in the reservoir, so the candidate pool represents the whole   */
/* streamed portion diversely while memory stays bounded.            */
/* Dual-control validation and immutable snapshot pinning are        */
/* unchanged — reservoir sampling only changes WHICH candidates are  */
/* offered to validation.                                            */
/* ------------------------------------------------------------------ */

const FEED_BYTE_CAP = 4 * 1024 * 1024;
const SAMPLE_VALIDATION_CONCURRENCY = 6;

const DOMAIN_RE_SIMPLE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;

function extractFeedDomain(line: string, format: "domains" | "hosts" | "urls"): string | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!") || trimmed.startsWith("//")) return null;
  let candidate = trimmed;
  if (format === "urls") {
    try {
      const u = new URL(trimmed);
      candidate = u.hostname;
    } catch {
      return null;
    }
  } else if (format === "hosts") {
    const parts = trimmed.split(/\s+/);
    candidate = parts.length >= 2 && /^(0\.0\.0\.0|127\.0\.0\.1)$/.test(parts[0] ?? "") ? (parts[1] ?? "") : (parts[0] ?? "");
  } else {
    const parts = trimmed.split(/\s+/);
    candidate = parts[0] ?? "";
  }
  candidate = candidate.toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_RE_SIMPLE.test(candidate)) return null;
  if (candidate === "localhost") return null;
  return candidate;
}

/**
 * Stream a feed body up to `maxBytes` and reservoir-sample up to
 * `sampleSize` domains. Returns the sampled domains plus the count of
 * distinct valid domains seen inside the streamed prefix (used as the
 * snapshot's rawCount — it is the count within the cap, not a claim
 * about the feed's total size beyond the cap).
 */
async function fetchReservoirSample(
  url: string,
  format: "domains" | "hosts" | "urls",
  sampleSize: number,
  maxBytes: number = FEED_BYTE_CAP,
): Promise<{ domains: string[]; rawSeen: number }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 90000);
  let res: Response;
  try {
    res = await fetch(url, { headers: { "user-agent": "dns-testing-tool/1.0" }, signal: ctrl.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) throw new Error(`feed HTTP ${res.status}`);
  if (!res.body) {
    const text = await res.text();
    const reservoir: string[] = [];
    const seen = new Set<string>();
    let validCount = 0;
    for (const line of text.split(/\r?\n/)) {
      const d = extractFeedDomain(line, format);
      if (!d || seen.has(d)) continue;
      seen.add(d);
      validCount++;
      if (reservoir.length < sampleSize) reservoir.push(d);
      else {
        const j = Math.floor(Math.random() * validCount);
        if (j < sampleSize) reservoir[j] = d;
      }
    }
    return { domains: reservoir, rawSeen: validCount };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  const reservoir: string[] = [];
  const seen = new Set<string>();
  let leftover = "";
  let bytesRead = 0;
  let validCount = 0;
  const consider = (line: string) => {
    const d = extractFeedDomain(line, format);
    if (!d || seen.has(d)) return;
    seen.add(d);
    validCount++;
    if (reservoir.length < sampleSize) {
      reservoir.push(d);
    } else {
      const j = Math.floor(Math.random() * validCount);
      if (j < sampleSize) reservoir[j] = d;
    }
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      bytesRead += value.byteLength;
      const chunk = leftover + decoder.decode(value, { stream: true });
      const lines = chunk.split(/\r?\n/);
      leftover = lines.pop() ?? "";
      for (const line of lines) consider(line);
      if (bytesRead >= maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        break;
      }
    }
    if (leftover) consider(leftover);
  } finally {
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
  return { domains: reservoir, rawSeen: validCount };
}

const CONTROL_URLS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/dns-query",
];

/**
 * Dual-control validation, capped at concurrency 6 (Neon rebuild
 * finding): bursts of 16–24 simultaneous proxied CONNECT tunnels
 * caused proxy-level timeouts during sample refresh — our own refresh
 * has already failed loudly once under load. Slower-but-successful
 * beats fast-and-failed; the loud-failure behaviour on control
 * outage (assertControlsHealthy) is unchanged.
 */
async function validateWithControls(domains: string[]): Promise<string[]> {
  const results = await pooled(domains, SAMPLE_VALIDATION_CONCURRENCY, async (d) => {
    try {
      const answers = await Promise.all(CONTROL_URLS.map((u) => dohQuery(u, d)));
      const a = answers[0];
      const b = answers[1];
      if (!a || !b) return null;
      return hasRealA(a) && hasRealA(b) ? d : null;
    } catch {
      return null;
    }
  });
  return results.filter((d): d is string => d !== null);
}

/** Provenance-preserving validation: same dual-control rule, same
 *  concurrency cap, but each validated domain keeps the source feed
 *  it was drawn from (v7 provenance). */
async function validateTagged(
  candidates: Array<{ domain: string; source: string }>,
): Promise<Array<{ domain: string; source: string }>> {
  const seen = new Set<string>();
  const unique: Array<{ domain: string; source: string }> = [];
  for (const c of candidates) {
    if (seen.has(c.domain)) continue;
    seen.add(c.domain);
    unique.push(c);
  }
  const results = await pooled(unique, SAMPLE_VALIDATION_CONCURRENCY, async (c) => {
    try {
      const answers = await Promise.all(CONTROL_URLS.map((u) => dohQuery(u, c.domain)));
      const a = answers[0];
      const b = answers[1];
      if (!a || !b) return null;
      return hasRealA(a) && hasRealA(b) ? c : null;
    } catch {
      return null;
    }
  });
  return results.filter((x): x is { domain: string; source: string } => x !== null);
}

async function validateCnameCloaksTagged(
  candidates: Array<{ domain: string; source: string }>,
): Promise<Array<{ domain: string; source: string }>> {
  const results = await pooled(candidates, 5, async (c) => {
    try {
      const ans = await dohQuery(CONTROL_URLS[0] as string, c.domain, "CNAME");
      const hit = ans.cnames.some((cn) => CNAME_TRACKER_TARGETS.some((t) => cn === t || cn.endsWith(`.${t}`)));
      if (!hit) return null;
      const valid = await validateWithControls([c.domain]);
      return valid.length > 0 ? c : null;
    } catch {
      return null;
    }
  });
  return results.filter((x): x is { domain: string; source: string } => x !== null);
}

interface SampleSet {
  category: string;
  domains: string[];
  /** Provenance: domain -> source feed id (e.g. "phishing-db",
   *  "cert-pl", "openphish", "blocklist-malware", "hagezi-nrd7",
   *  "curated"). Empty for snapshots built before v7. Display /
   *  investigation only — never used by scoring. */
  sources: Record<string, string>;
  rawCount: number;
  sourceDate: string;
  fetchedAt: Date;
}

/** Encode a snapshot's domains + provenance into the existing
 *  domains_json text column without a schema migration. New rows
 *  store an object {domains, sources} when provenance exists;
 *  rows without provenance keep the legacy plain-array encoding so
 *  older readers still parse them. */
function encodeDomainsJson(domains: string[], sources: Record<string, string>): string {
  if (sources && Object.keys(sources).length > 0) {
    return JSON.stringify({ domains, sources });
  }
  return JSON.stringify(domains);
}

/** Decode domains_json in any historical shape:
 *  - legacy: ["a.com", ...]
 *  - v7 object: {domains: [...], sources: {domain: source}}
 *  - array of objects: [{domain, source}, ...] (defensive) */
function decodeDomainsJson(raw: string): { domains: string[]; sources: Record<string, string> } {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      if (parsed.length > 0 && typeof parsed[0] === "object" && parsed[0] !== null) {
        const domains: string[] = [];
        const sources: Record<string, string> = {};
        for (const item of parsed as Array<{ domain?: string; source?: string }>) {
          if (item.domain) {
            domains.push(item.domain);
            if (item.source) sources[item.domain] = item.source;
          }
        }
        return { domains, sources };
      }
      return { domains: parsed as string[], sources: {} };
    }
    if (parsed && typeof parsed === "object") {
      const obj = parsed as { domains?: string[]; sources?: Record<string, string> };
      return { domains: obj.domains ?? [], sources: obj.sources ?? {} };
    }
  } catch { /* fall through */ }
  return { domains: [], sources: {} };
}

function sampleSetId(sets: SampleSet[]): string {
  const latest = sets.reduce((m, s) => Math.max(m, s.fetchedAt.getTime()), 0);
  return `ss-${new Date(latest || Date.now()).toISOString().slice(0, 16).replace("T", "-")}`;
}

// Server-load signals for the latency reliability flag: a run whose
// dedicated latency phase executes while another run is in flight or the
// sample sets are being rebuilt was measured under load, and its latency
// must not be scored as if it were clean.
let activeRunExecutions = 0;
let sampleBuildsInFlight = 0;

/* ------------------------------------------------------------------ */
/* Versioned sample snapshots (audit fix #3)                           */
/*                                                                     */
/* Sample sets are IMMUTABLE once created: a refresh builds a brand-   */
/* new snapshot under a fresh set_id and atomically flips the          */
/* sample_state pointer; existing snapshot rows are never updated.     */
/* Jobs capture the set_id at ENQUEUE time and the worker loads that   */
/* exact snapshot, so a refresh landing mid-queue can never drift a    */
/* baseline pass (the Dec 3 defect: NRD denominators 37 vs ~75).       */
/* ------------------------------------------------------------------ */

async function currentSampleSetId(ctx: Ctx): Promise<string> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.sampleState).where(eq(schema.sampleState.id, 1)).limit(1);
  if (rows[0]?.currentSetId) return rows[0].currentSetId;
  // Legacy fallback: pre-versioning data lives in the samples table.
  const legacy = await db.select().from(schema.samples);
  if (legacy.length === 0) return "";
  return sampleSetId(
    legacy.map((r) => ({ category: r.category, domains: [], sources: {}, rawCount: r.rawCount, sourceDate: r.sourceDate, fetchedAt: r.fetchedAt })),
  );
}

async function loadSnapshot(ctx: Ctx, setId: string): Promise<SampleSet[] | null> {
  if (!setId) return null;
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.sampleSnapshots).where(eq(schema.sampleSnapshots.setId, setId));
  if (rows.length === 0) return null;
  return rows.map((r) => {
    const decoded = decodeDomainsJson(r.domainsJson);
    return {
      category: r.category,
      domains: decoded.domains,
      sources: decoded.sources,
      rawCount: r.rawCount,
      sourceDate: r.sourceDate,
      fetchedAt: r.fetchedAt,
    };
  });
}

async function loadLegacySamples(ctx: Ctx): Promise<SampleSet[]> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.samples).orderBy(asc(schema.samples.category));
  return rows.map((r) => {
    const decoded = decodeDomainsJson(r.domainsJson);
    return {
      category: r.category,
      domains: decoded.domains,
      sources: decoded.sources,
      rawCount: r.rawCount,
      sourceDate: r.sourceDate,
      fetchedAt: r.fetchedAt,
    };
  });
}

/** Health-check both validation controls before a refresh (fix #8). */
async function assertControlsHealthy(): Promise<void> {
  const results = await Promise.all(
    CONTROL_URLS.map(async (u) => {
      try {
        return hasRealA(await dohQuery(u, "example.com"));
      } catch {
        return false;
      }
    }),
  );
  if (results.some((ok) => !ok)) {
    throw new Error(
      "Sample refresh aborted: one of the validation controls (Cloudflare / Google unfiltered) is unreachable, so new samples cannot be validated. The previous sample set is unchanged.",
    );
  }
}

async function buildSamples(ctx: Ctx): Promise<SampleSet[]> {
  const db = ctx.db<typeof schema>();
  void db;
  void ctx;
  const today = new Date().toISOString().slice(0, 10);
  const builtAt = new Date(); // one shared timestamp for the whole snapshot
  const sets: SampleSet[] = [];

  const pushTagged = (category: string, rawCount: number, validated: Array<{ domain: string; source: string }>, sourceDate: string) => {
    const domains = validated.map((v) => v.domain);
    const sources: Record<string, string> = {};
    for (const v of validated) sources[v.domain] = v.source;
    sets.push({ category, domains, sources, rawCount, sourceDate, fetchedAt: builtAt });
  };

  const pushCurated = async (category: string, list: string[], sourceDate: string) => {
    const candidates = list.map((d) => ({ domain: d, source: "curated" }));
    const validated = await validateTagged(candidates);
    pushTagged(category, list.length, validated, sourceDate);
  };

  // Ads/trackers (v8): the curated core PLUS the two community test
  // corpora — d3ward toolz hosts feed both categories,
  // WindowsSpyBlocker telemetry feeds trackers only. Hosts-format
  // parsing (0.0.0.0 / 127.0.0.1 prefixes stripped, comments and
  // wildcards rejected by the domain check) happens inside
  // fetchReservoirSample; dual-control validation and provenance
  // tagging are the same validateTagged path as every other feed.
  // Curated entries come first so a domain present in both keeps the
  // "curated" provenance tag (validateTagged dedupes first-wins).
  const feedCandidates = async (url: string, source: string, n: number): Promise<Array<{ domain: string; source: string }>> => {
    try {
      const r = await fetchReservoirSample(url, "hosts", n);
      return r.domains.map((d) => ({ domain: d, source }));
    } catch {
      return []; // feed down: category builds from the remaining sources
    }
  };
  const d3wardCandidates = await feedCandidates(D3WARD_URL, "d3ward", 200);
  const wsbCandidates = await feedCandidates(WSB_URL, "windowsspyblocker", 200);
  const pushAugmented = async (category: string, list: string[], extra: Array<{ domain: string; source: string }>) => {
    const candidates = [...list.map((d) => ({ domain: d, source: "curated" })), ...extra];
    const validated = await validateTagged(candidates);
    pushTagged(category, candidates.length, validated, "curated list + community test feeds");
  };
  await pushAugmented("ads", ADS_DOMAINS, d3wardCandidates);
  await pushAugmented("trackers", TRACKER_DOMAINS, [...d3wardCandidates, ...wsbCandidates]);
  await pushCurated("overblock1", OVERBLOCK_TIER1, "curated list");
  await pushCurated("overblock2", OVERBLOCK_TIER2, "curated list");
  {
    const candidates = CNAME_CANDIDATES.map((d) => ({ domain: d, source: "curated" }));
    const validated = await validateCnameCloaksTagged(candidates);
    pushTagged("cname", CNAME_CANDIDATES.length, validated, "curated list");
  }

  // Malware/phishing + NRD: reservoir-sampled across the whole streamed
  // feed (4MB cap) with per-feed provenance (v7). Candidate counts keep
  // the previous stratification (~half phishing feeds, ~half C2) so
  // validation load stays comparable; only the SELECTION method and
  // the provenance recording changed. Dual-control validation (both
  // Cloudflare + Google must return a real A) is unchanged and capped
  // at concurrency 6 via validateTagged.
  let malwareRawCount = 0;
  const malwareCandidates: Array<{ domain: string; source: string }> = [];
  try {
    const r = await fetchReservoirSample(PHISHING_URL, "domains", 150);
    malwareRawCount += r.rawSeen;
    for (const d of r.domains) malwareCandidates.push({ domain: d, source: "phishing-db" });
  } catch { /* feed down */ }
  try {
    const r = await fetchReservoirSample(CERTPL_URL, "domains", 100);
    malwareRawCount += r.rawSeen;
    for (const d of r.domains) malwareCandidates.push({ domain: d, source: "cert-pl" });
  } catch { /* feed down */ }
  try {
    const r = await fetchReservoirSample(OPENPHISH_URL, "urls", 60);
    malwareRawCount += r.rawSeen;
    for (const d of r.domains) malwareCandidates.push({ domain: d, source: "openphish" });
  } catch { /* feed down */ }
  try {
    const r = await fetchReservoirSample(C2_HOSTS_URL, "hosts", 220);
    malwareRawCount += r.rawSeen;
    for (const d of r.domains) malwareCandidates.push({ domain: d, source: "blocklist-malware" });
  } catch { /* C2 feed down: phishing-only sample this build */ }

  // Dedupe (first source wins) + shuffle so validation order does not
  // favour one feed, then cap to the historical candidate budget.
  {
    const seen = new Set<string>();
    const deduped: Array<{ domain: string; source: string }> = [];
    for (const c of malwareCandidates) {
      if (seen.has(c.domain)) continue;
      seen.add(c.domain);
      deduped.push(c);
    }
    // Fisher-Yates shuffle for validation fairness
    for (let i = deduped.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      const a = deduped[i] as { domain: string; source: string };
      deduped[i] = deduped[j] as { domain: string; source: string };
      deduped[j] = a;
    }
    const capped = deduped.slice(0, MALWARE_SAMPLE);
    if (capped.length > 0) {
      const validated = await validateTagged(capped);
      if (validated.length > 0) {
        pushTagged("malware", malwareRawCount, validated, today);
        // Informational sub-sets (overhaul item 7) — now DERIVED from
        // the validated malware set by provenance instead of being
        // re-validated separately, so the sub-rates always sum to the
        // combined rate's denominator. Composite uses "malware" only.
        const phishValidated = validated.filter((v) => v.source === "phishing-db" || v.source === "cert-pl" || v.source === "openphish");
        const c2Validated = validated.filter((v) => v.source === "blocklist-malware");
        if (phishValidated.length > 0) pushTagged("malware_phish", malwareRawCount, phishValidated, today);
        if (c2Validated.length > 0) pushTagged("malware_c2", malwareRawCount, c2Validated, today);
      }
    }
  }

  try {
    const r = await fetchReservoirSample(NRD_URL, "domains", NRD_SAMPLE);
    const candidates = r.domains.map((d) => ({ domain: d, source: "hagezi-nrd7" }));
    if (candidates.length > 0) {
      const validated = await validateTagged(candidates);
      pushTagged("nrd", r.rawSeen, validated, today);
    }
  } catch { /* NRD feed down: category merged from the previous snapshot */ }

  return sets;
}

/** Build + persist a NEW immutable snapshot and flip the pointer. */
async function refreshSampleSets(ctx: Ctx): Promise<SampleSet[]> {
  await assertControlsHealthy();
  sampleBuildsInFlight++;
  try {
    const built = await buildSamples(ctx);
    const previous = (await loadSnapshot(ctx, await currentSampleSetId(ctx))) ?? (await loadLegacySamples(ctx));
    // Categories the build could not produce (a feed was down) carry over
    // from the previous snapshot rather than vanishing.
    const merged = new Map<string, SampleSet>();
    for (const s of previous) merged.set(s.category, s);
    for (const s of built) merged.set(s.category, s);
    const sets = [...merged.values()];
    if (!EXPECTED_CATEGORIES.every((c) => merged.has(c))) {
      throw new Error("Sample refresh produced an incomplete snapshot; the previous sample set is unchanged.");
    }
    const setId = sampleSetId(built.length > 0 ? built : sets);
    const db = ctx.db<typeof schema>();
    for (const s of sets) {
      await db
        .insert(schema.sampleSnapshots)
        .values({
          setId,
          category: s.category,
          domainsJson: encodeDomainsJson(s.domains, s.sources ?? {}),
          rawCount: s.rawCount,
          sourceDate: s.sourceDate,
          fetchedAt: s.fetchedAt,
        })
        .onConflictDoNothing();
    }
    await db
      .insert(schema.sampleState)
      .values({ id: 1, currentSetId: setId, updatedAt: new Date() })
      .onConflictDoUpdate({ target: schema.sampleState.id, set: { currentSetId: setId, updatedAt: new Date() } });
    // Mirror into the legacy samples table for any older reader.
    for (const s of sets) {
      const row = { category: s.category, domainsJson: encodeDomainsJson(s.domains, s.sources ?? {}), rawCount: s.rawCount, sourceDate: s.sourceDate, fetchedAt: s.fetchedAt };
      await db.insert(schema.samples).values(row).onConflictDoUpdate({ target: schema.samples.category, set: row });
    }
    return sets.map((s) => ({ ...s }));
  } finally {
    sampleBuildsInFlight--;
  }
}

async function getSamples(ctx: Ctx, force: boolean, pinnedSetId?: string): Promise<SampleSet[]> {
  if (pinnedSetId) {
    const pinned = await loadSnapshot(ctx, pinnedSetId);
    if (pinned && pinned.length > 0) return pinned;
  }
  const currentId = await currentSampleSetId(ctx);
  const current = (await loadSnapshot(ctx, currentId)) ?? (await loadLegacySamples(ctx));
  const have = new Set(current.map((s) => s.category));
  // A set also counts as stale when it predates the v3 minimum
  // denominators (overhaul item 7): a snapshot that cannot produce a
  // composite at all (ads <50, trackers <50, malware <100, NRD <30)
  // is rebuilt on first use after the upgrade instead of silently
  // landing every run "Incomplete".
  const count = (c: string) => current.find((s) => s.category === c)?.domains.length ?? 0;
  const meetsMinimums = count("ads") >= 50 && count("trackers") >= 50 && count("malware") >= 100 && count("nrd") >= 30;
  const fresh =
    EXPECTED_CATEGORIES.every((c) => have.has(c)) &&
    meetsMinimums &&
    current.every((s) => Date.now() - s.fetchedAt.getTime() < SAMPLE_MAX_AGE_MS);
  if (fresh && !force) return current;
  if (force) return refreshSampleSets(ctx);
  // Stale or missing: try a refresh, but never break a run over it — on
  // failure (e.g. controls unreachable) fall back to the previous set.
  try {
    return await refreshSampleSets(ctx);
  } catch (e) {
    if (current.length > 0) return current;
    throw e;
  }
}

/** Timestamp of the most recent successful sample refresh (rate limit). */
async function lastSampleRefreshAt(ctx: Ctx): Promise<number> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.sampleState).where(eq(schema.sampleState.id, 1)).limit(1);
  return rows[0]?.updatedAt.getTime() ?? 0;
}

/* ------------------------------------------------------------------ */
/* Scoring v3 (Neon audit Section D overhaul, user-adopted)            */
/*                                                                     */
/* Two scope-normalized tracks; every v3 run records scoring_version 3 */
/* (pre-v3 runs keep their stored scores untouched, tagged v2, or v1   */
/* for legacy imports). Latency is worth 0 points in both tracks —     */
/* measured and displayed, informational only.                         */
/*                                                                     */
/* Privacy track (All-in-One, Ads & Trackers, Family):                 */
/*   Score = clamp(35·malware + 25·ads + 25·trackers + 5·NRD +         */
/*   DNSSEC_pts − Overblock − Errors, 0, 100)                          */
/* Threats track (Security-Only):                                      */
/*   Score = clamp(75·malware + 15·NRD + DNSSEC_pts − Overblock −      */
/*   Errors, 0, 100). Ads/trackers are not scored; the Privacy         */
/*   subscore is null and displays "n/a — threats-only scope".         */
/* DNSSEC_pts: full pass 10 · partial 5 · fail 0 (three-level).        */
/* Overblock: −5.0/Tier-1, −1.5/Tier-2, cap −30; ≥4 Tier-1 blocked     */
/*   withholds the composite entirely ("High overblock").              */
/* Errors (scored suites only): ≤2% → 0; 2–15% → −10·(rate−.02)/.13    */
/*   + Degraded; >15% → composite withheld ("Unreliable").             */
/* Minimum denominators: privacy track ads ≥50, trackers ≥50,          */
/*   malware ≥100; threats track malware ≥100; NRD ≥30 and overblock   */
/*   ≥30 are secondary minimums. A core category below minimum →       */
/*   "Incomplete" (no composite); a secondary category missing →       */
/*   renormalize over available weight, badge "Partial".               */
/* Descriptive subscores (not the composite): Security /50 =           */
/*   30·malware + 10·NRD + DNSSEC_pts; Privacy /40 = 20·ads +          */
/*   20·trackers. Bands: 85+ Excellent, 70+ Strong, 55+ Moderate,      */
/*   40+ Limited, <40 Minimal — the full 100 is attainable in both     */
/*   tracks, so the bands are meaningful again.                        */
/* Controls (Unfiltered group) get no composite.                       */
/* ------------------------------------------------------------------ */

/* Category roles (audit fix #6). CORE categories gate the composite
 * per track (see minimums above). SECONDARY categories renormalize
 * when missing. INFORMATIONAL suites (CNAME-cloaking, AAAA spot-check)
 * never enter the composite and their errors do NOT count toward the
 * scored error rate — Degraded/Unreliable apply to the scored suites
 * only (ads, trackers, malware, NRD, overblock T1/T2, DNSSEC, and the
 * dedicated latency probes, whose errors count even though latency
 * itself scores 0 points in v3). */
export const CORE_CATEGORIES = ["ads", "trackers", "malware"] as const;
export const SECONDARY_CATEGORIES = ["nrd", "dnssec"] as const;
export const INFORMATIONAL_CATEGORIES = ["cname", "aaaa"] as const;

export type ScoreTrack = "privacy" | "threats";

export function trackForScope(scope: string): ScoreTrack {
  return scope === "Security-Only" ? "threats" : "privacy";
}

export interface ScoreInput {
  isControl: boolean;
  track: ScoreTrack;
  malwareBlocked: number; malwareTested: number;
  adsBlocked: number; adsTested: number;
  trackersBlocked: number; trackersTested: number;
  nrdBlocked: number; nrdTested: number;
  tier1Blocked: number; tier2Blocked: number; overblockTested: number;
  /** 10 / 5 / 0 for pass / partial / fail; null when not measured. */
  dnssecPoints: number | null;
  errorRate: number;
}

export interface ScoreResult {
  score: number | null;
  security: number;
  privacy: number | null;
  performance: number | null;
  band: string | null;
  status: "complete" | "partial" | "incomplete" | "unreliable" | "control" | "high-overblock";
  degraded: boolean;
}

function bandFor(score: number): string {
  if (score >= 85) return "Excellent";
  if (score >= 70) return "Strong";
  if (score >= 55) return "Moderate";
  if (score >= 40) return "Limited";
  return "Minimal";
}

function computeScore(inp: ScoreInput): ScoreResult {
  const ratio = (b: number, t: number) => (t > 0 ? b / t : 0);
  const malwareRate = ratio(inp.malwareBlocked, inp.malwareTested);
  const adsRate = ratio(inp.adsBlocked, inp.adsTested);
  const trackersRate = ratio(inp.trackersBlocked, inp.trackersTested);
  const nrdRate = ratio(inp.nrdBlocked, inp.nrdTested);
  const dnssecPts = inp.dnssecPoints ?? 0;
  // Descriptive subscores (kept from v2 definitions; not the composite).
  const security = Math.round((30 * malwareRate + 10 * nrdRate + dnssecPts) * 10) / 10;
  const privacy = inp.track === "threats" ? null : Math.round((20 * adsRate + 20 * trackersRate) * 10) / 10;
  const performance: number | null = null; // v3: latency is informational only

  if (inp.isControl) {
    return { score: null, security, privacy, performance, band: null, status: "control", degraded: false };
  }
  if (inp.errorRate > 0.15) {
    return { score: null, security, privacy, performance, band: null, status: "unreliable", degraded: true };
  }
  if (inp.tier1Blocked >= 4) {
    // High overblock (overhaul item 6): breaking ≥4 core services
    // withholds the composite outright.
    return { score: null, security, privacy, performance, band: null, status: "high-overblock", degraded: inp.errorRate > 0.02 };
  }
  const coreOk =
    inp.track === "threats"
      ? inp.malwareTested >= 100
      : inp.adsTested >= 50 && inp.trackersTested >= 50 && inp.malwareTested >= 100;
  if (!coreOk) {
    return { score: null, security, privacy, performance, band: null, status: "incomplete", degraded: inp.errorRate > 0.02 };
  }
  const nrdOk = inp.nrdTested >= 30;
  const dnssecOk = inp.dnssecPoints !== null;
  const overblockOk = inp.overblockTested >= 30;
  const partial = !(nrdOk && dnssecOk);

  let raw: number;
  let available: number;
  if (inp.track === "threats") {
    raw = 75 * malwareRate;
    available = 75;
    if (nrdOk) { raw += 15 * nrdRate; available += 15; }
  } else {
    raw = 35 * malwareRate + 25 * adsRate + 25 * trackersRate;
    available = 85;
    if (nrdOk) { raw += 5 * nrdRate; available += 5; }
  }
  if (dnssecOk) { raw += dnssecPts; available += 10; }
  const base = partial ? (raw / available) * 100 : raw;

  const overblockPenalty = overblockOk
    ? Math.min(30, 5.0 * inp.tier1Blocked + 1.5 * inp.tier2Blocked)
    : 0;
  const errorPenalty = inp.errorRate <= 0.02 ? 0 : (10 * (inp.errorRate - 0.02)) / 0.13;
  const score = Math.round(Math.max(0, Math.min(100, base - overblockPenalty - errorPenalty)));
  return {
    score,
    security,
    privacy,
    performance,
    band: bandFor(score),
    status: partial ? "partial" : "complete",
    degraded: inp.errorRate > 0.02,
  };
}

function scopeForKey(key: string | undefined, isCustom: boolean): string {
  if (isCustom) return "All-in-One";
  const def = key ? CATALOG.find((p) => p.key === key) : undefined;
  return def?.scope ?? "All-in-One";
}

/* ------------------------------------------------------------------ */
/* Test runner                                                         */
/* ------------------------------------------------------------------ */

interface DetailEntry {
  domain: string;
  status: "blocked" | "allowed" | "error";
  /** Raw evidence (audit fix #4): resolver rcode, RFC 8914 EDE codes,
   *  and answer IPs, so classification decisions are debuggable. */
  rcode?: number;
  ede?: number[];
  ips?: string[];
  /** v7 provenance: source feed this sample domain was drawn from
   *  (malware/NRD especially). Display/investigation only. */
  source?: string;
  /** v7 canary evidence: the REFUSED canary's actual rcode at the
   *  time this category was tested (0=NOERROR, 3=NXDOMAIN,
   *  5=REFUSED, null=canary unreachable). Present on entries whose
   *  classification depended on the canary check. */
  canaryRcode?: number | null;
}

interface CategoryResult {
  blocked: number;
  tested: number; // non-error queries only
  errors: number;
  total: number;
  detail: DetailEntry[];
}

type Classify = "blocked" | "allowed" | "error";

/* Explicit ordered classification table (audit fix #4, canary rule
 * corrected in v7 per the Neon rebuild). First match wins:
 *  1. EDE 18 (Prohibited / rate-limited)        → Error   (overrides all)
 *  2. EDE 15/16/17 (Blocked / Censored / Filtered) → Blocked
 *  3. SERVFAIL                                   → Error
 *  4. NXDOMAIN                                   → Blocked
 *  5. REFUSED                                    → Blocked only while the
 *     random-subdomain canary is alive (see below), otherwise Error
 *  6. NOERROR with no answers (NODATA for a control-validated domain),
 *     or all answers sinkhole (0.0.0.0, 127.0.0.1, ::, ::1, OpenDNS
 *     guide range 146.112.61.0/24)               → Blocked
 *  7. Any other rcode                            → Error
 *  8. Real answers                               → Allowed
 * Transport failures never reach this table: on the fast path the
 * engine retries rate-limit signals with backoff (never errors) and
 * only a failure that survives every retry is recorded as Error by
 * the caller; the legacy path records any transport failure as Error. */
function classify(ans: DnsAnswer, canaryOk: boolean): Classify {
  if (ans.ede.includes(18)) return "error";
  if (ans.ede.includes(15) || ans.ede.includes(16) || ans.ede.includes(17)) return "blocked";
  if (ans.rcode === 2) return "error"; // SERVFAIL
  if (ans.rcode === 3) return "blocked"; // NXDOMAIN
  if (ans.rcode === 5) return canaryOk ? "blocked" : "error"; // REFUSED
  if (ans.rcode !== 0) return "error";
  if (ans.ips.length === 0) return "blocked"; // NODATA
  if (ans.ips.every(isSinkhole)) return "blocked";
  return "allowed";
}

export interface CanaryResult {
  /** True when the resolver is serving us (see rule below). */
  alive: boolean;
  /** The canary probe's actual rcode, or null when it was unreachable
   *  (transport failure / timeout). Logged in per-domain detail. */
  rcode: number | null;
}

/**
 * REFUSED canary — v7 semantics (Neon rebuild DECISIONS #3).
 *
 * Worked example: to decide whether a REFUSED for `tracker.example`
 * is a policy block or the resolver globally refusing us, we query a
 * guaranteed-uncached random label, e.g.
 * `canary-mx8hd4zh.example.com`:
 *  - Resolver answers NXDOMAIN (rcode 3) → ALIVE. example.com is not
 *    a wildcard zone, so a random label *should* NXDOMAIN; that
 *    answer proves the resolver accepted and processed our query.
 *    The target REFUSED is therefore a policy block → Blocked.
 *  - Resolver answers NOERROR (rcode 0, with or without answers)
 *    → ALIVE for the same reason → target REFUSED is Blocked.
 *  - Resolver answers REFUSED (rcode 5) for the canary itself, or
 *    the canary query fails/times out → NOT alive. We cannot
 *    distinguish a policy block from a global refusal, so the
 *    target REFUSED is an Error, never a Block.
 *
 * The previous implementation additionally required a real A record
 * for `example.com` AND accepted rcode 5 as "alive" ([0,3,5]) — both
 * wrong: requiring an A record misclassifies genuine policy REFUSEDs
 * when the canary legitimately NXDOMAINs with no A record, and
 * counting REFUSED as alive makes the check vacuous.
 */
export async function checkRefusedCanary(
  dohUrl: string,
  queryFn?: (name: string) => Promise<DnsAnswer>,
): Promise<CanaryResult> {
  const q = queryFn ?? ((name: string) => dohQuery(dohUrl, name));
  const nonce = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
  try {
    const probe = await q(`canary-${nonce}.example.com`);
    // ANY non-REFUSED DNS response proves serving: NOERROR (0) or
    // NXDOMAIN (3) are the expected alive signals. Other rcodes
    // (e.g. SERVFAIL 2) still prove the resolver responded with a
    // DNS answer rather than REFUSED, but we treat only 0/3 as
    // alive — a SERVFAIL-ing resolver is not reliably serving.
    const alive = probe.rcode === 0 || probe.rcode === 3;
    return { alive, rcode: probe.rcode };
  } catch {
    return { alive: false, rcode: null };
  }
}

/** Back-compat boolean wrapper (older call sites / tests). */
export async function canaryResolves(dohUrl: string, queryFn?: (name: string) => Promise<DnsAnswer>): Promise<boolean> {
  const r = await checkRefusedCanary(dohUrl, queryFn);
  return r.alive;
}

async function testCategory(
  dohUrl: string,
  domains: string[],
  onTick?: () => void,
  sourceMap?: Record<string, string>,
  canaryOverride?: CanaryResult,
): Promise<CategoryResult> {
  const canary = canaryOverride ?? (await checkRefusedCanary(dohUrl));
  const detail = await pooled(domains, 5, async (domain) => {
    const source = sourceMap?.[domain];
    try {
      const ans = await dohQuery(dohUrl, domain);
      const entry: DetailEntry = {
        domain,
        status: classify(ans, canary.alive),
        rcode: ans.rcode,
        ede: ans.ede,
        ips: ans.ips.slice(0, 4),
        ...(source ? { source } : {}),
        canaryRcode: canary.rcode,
      };
      return entry;
    } catch {
      return { domain, status: "error" as const, ...(source ? { source } : {}), canaryRcode: canary.rcode };
    } finally {
      onTick?.();
    }
  });
  const errors = detail.filter((d) => d.status === "error").length;
  const blocked = detail.filter((d) => d.status === "blocked").length;
  return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
}

/* Fast-path category test: same classification table and evidence
 * logging as the legacy path, but queries ride the pacer (QPS cap +
 * dynamic AIMD concurrency + latency quiet lock) and an answer that
 * classifies as an rcode-level error (SERVFAIL, or REFUSED while the
 * canary is down) gets exactly one retry after 500ms before it is
 * recorded as an error (Neon speedup item 3). */
async function classifyWithRcodeRetry(
  engine: FastEngine,
  domain: string,
  canary: CanaryResult | boolean,
  source?: string,
): Promise<DetailEntry> {
  const canaryAlive = typeof canary === "boolean" ? canary : canary.alive;
  const canaryRcode = typeof canary === "boolean" ? undefined : canary.rcode;
  const ans = await engine.query(domain);
  let cls = classify(ans, canaryAlive);
  let finalAns = ans;
  if (cls === "error" && (ans.rcode === 2 || ans.rcode === 5)) {
    await sleep(500);
    try {
      const ans2 = await engine.query(domain);
      finalAns = ans2;
      cls = classify(ans2, canaryAlive);
    } catch {
      /* keep the original error classification */
    }
  }
  return {
    domain,
    status: cls,
    rcode: finalAns.rcode,
    ede: finalAns.ede,
    ips: finalAns.ips.slice(0, 4),
    ...(source ? { source } : {}),
    ...(canaryRcode !== undefined ? { canaryRcode } : {}),
  };
}

async function testCategoryFast(
  engine: FastEngine,
  domains: string[],
  tierCap: number,
  canary: CanaryResult | boolean,
  onTick?: () => void,
  sourceMap?: Record<string, string>,
): Promise<CategoryResult> {
  const canaryRcode = typeof canary === "boolean" ? undefined : canary.rcode;
  const detail = await pooledDynamic(
    domains,
    { maxInFlight: () => engine.pacer.maxInFlight(tierCap), beforeDispatch: () => engine.pacer.acquire() },
    async (domain) => {
      const source = sourceMap?.[domain];
      try {
        return await classifyWithRcodeRetry(engine, domain, canary, source);
      } catch {
        return { domain, status: "error" as const, ...(source ? { source } : {}), ...(canaryRcode !== undefined ? { canaryRcode } : {}) };
      } finally {
        onTick?.();
      }
    },
  );
  const errors = detail.filter((d) => d.status === "error").length;
  const blocked = detail.filter((d) => d.status === "blocked").length;
  return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
}

function shuffle<T>(items: T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    const a = out[i] as T;
    out[i] = out[j] as T;
    out[j] = a;
  }
  return out;
}

/* Bulk tier (Neon speedup item 6): ads + trackers + malware + NRD (and
 * any custom domains) flattened and SHUFFLED into one pool at the
 * host-group cap — no per-suite barriers, so the dead-domain straggler
 * tail is paid once per run instead of once per suite, and bursts of
 * slow NRD names are smoothed across the whole pool. */
async function testBulkFast(
  engine: FastEngine,
  cats: Array<{ cat: string; domains: string[]; sources?: Record<string, string> }>,
  tierCap: number,
  canary: CanaryResult | boolean,
  onTick?: () => void,
): Promise<Map<string, CategoryResult>> {
  const canaryRcode = typeof canary === "boolean" ? undefined : canary.rcode;
  const items = shuffle(cats.flatMap((c) => c.domains.map((domain) => ({ cat: c.cat, domain, source: c.sources?.[domain] }))));
  const entries = await pooledDynamic(
    items,
    { maxInFlight: () => engine.pacer.maxInFlight(tierCap), beforeDispatch: () => engine.pacer.acquire() },
    async (item) => {
      try {
        const entry = await classifyWithRcodeRetry(engine, item.domain, canary, item.source);
        return { cat: item.cat, entry };
      } catch {
        return { cat: item.cat, entry: { domain: item.domain, status: "error" as const, ...(item.source ? { source: item.source } : {}), ...(canaryRcode !== undefined ? { canaryRcode } : {}) } };
      } finally {
        onTick?.();
      }
    },
  );
  const out = new Map<string, CategoryResult>();
  for (const c of cats) out.set(c.cat, { blocked: 0, tested: 0, errors: 0, total: 0, detail: [] });
  for (const { cat, entry } of entries) {
    const r = out.get(cat);
    if (!r) continue;
    r.detail.push(entry);
    r.total++;
    if (entry.status === "error") r.errors++;
    else {
      r.tested++;
      if (entry.status === "blocked") r.blocked++;
    }
  }
  return out;
}

interface LatencyResult {
  /** Cached-lookup median — the headline number, stored in
   *  latency_median_ms so history stays comparable across the v6
   *  methodology change. */
  median: number | null;
  min: number | null;
  p95: number | null;
  /** Cached-lookup p90: "9 in 10 answered within". */
  p90: number | null;
  /** Warm-repeat median (v8): the same 8 cached names queried again
   *  immediately after the cached round — names the resolver was
   *  definitely just asked, so this is its pure cache-hit path.
   *  Informational only, like every latency figure. */
  warmMedian: number | null;
  /** How many of the 8 warm-repeat probes answered. */
  warmAnswered: number;
  /** Connection setup + first lookup on a fresh connection (once). */
  connectMs: number | null;
  /** Uncached (random nonexistent label) median + p95. */
  uncachedMedian: number | null;
  uncachedP95: number | null;
  /** NSID self-identification from any probe that carried one. */
  pop: string | null;
  /** Probes that went unanswered within the per-query timeout, across
   *  all three parts. Counted, never interpolated or silently dropped
   *  (DNS Robot's honesty rule). */
  probeFailures: number;
  /** How many of the 8 cached probes answered — fewer than half marks
   *  the whole latency result unreliable. */
  cachedAnswered: number;
  /** Usable cached samples. */
  samples: number;
  /** Total probes attempted (1 connect + 8 cached + 8 warm + 6 uncached). */
  probes: number;
  errors: number;
}

/* Latency methodology v6 — the connection / cached / uncached split
 * popularized by DNS Robot's speed test (dnsrobot.net/dns-speed-test),
 * adapted to this server-side runner. Three separate things are timed
 * per resolver, all informational (0 points), all inside the existing
 * dedicated phase under the quiet lock, strictly sequential
 * (concurrency 1 — latency probes are never parallelized against
 * themselves), 23 probes total so the phase stays in its ~5–8s
 * budget:
 *
 *  1. CONNECTION SETUP (once): a fresh-connection query ("connection:
 *     close", no warm pool) — connection establishment + the first
 *     real lookup on the cold connection. Reported on its own, never
 *     averaged into the lookup numbers.
 *  2. CACHED LOOKUP (headline): 8 popular names any resolver already
 *     holds, on the warm connection. The MEDIAN ranks the resolver;
 *     p90 is reported as "9 in 10 answered within".
 *  2b. WARM REPEAT (v8, from the DNS.ULTIMATE benchmark panel): the
 *     SAME 8 names queried once more, immediately after the cached
 *     round. The resolver was definitely just asked these names, so
 *     the median of this round isolates the pure cache-hit path; the
 *     delta against the cached median shows how much of the cached
 *     number was first-ask cost. Stored in latency_warm_median_ms.
 *  3. UNCACHED LOOKUP: 6 random nonexistent labels — a fresh random
 *     label per probe, never repeated across probes or runs, under
 *     large neutral zones run by operators other than the resolver
 *     vendors under test. NXDOMAIN is the expected, correct answer;
 *     the time to that answer forces the recursive path, which is
 *     the point.
 *
 * Every probe carries an EDNS NSID option (RFC 5001); when a response
 * carries an NSID it is stored as the answering PoP. Absence is
 * normal and never fails a probe. A probe unanswered within the
 * per-query timeout is a FAILURE: counted in probeFailures, excluded
 * from the medians (which are computed over answered probes only). */
const LATENCY_CACHED_NAMES = [
  "google.com", "youtube.com", "facebook.com", "amazon.com",
  "netflix.com", "wikipedia.org", "github.com", "cloudflare.com",
];
const LATENCY_UNCACHED_ZONES = [
  "ietf.org", "w3.org", "mozilla.org", "apache.org", "kernel.org", "debian.org",
];
const LATENCY_PROBES_TOTAL = 23; // 1 connect + 8 cached + 8 warm repeat + 6 uncached

function randomLabel(): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let s = "nx-";
  for (let i = 0; i < 16; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return s;
}

function latencyStats(times: number[]): { median: number | null; min: number | null; p90: number | null; p95: number | null } {
  if (times.length === 0) return { median: null, min: null, p90: null, p95: null };
  const sorted = [...times].sort((a, b) => a - b);
  const pick = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] ?? 0;
  const r1 = (v: number) => Math.round(v * 10) / 10;
  return { median: r1(pick(0.5)), min: r1(sorted[0] ?? 0), p90: r1(pick(0.9)), p95: r1(pick(0.95)) };
}

async function measureLatencySuite(
  dohUrl: string,
  timeoutMs: number,
  onTick?: () => void,
): Promise<LatencyResult> {
  let failures = 0;
  let pop: string | null = null;
  const notePop = (ans: DnsAnswer) => { if (pop === null && ans.nsid) pop = ans.nsid; };

  // 1 — connection setup: fresh connection + first real query.
  let connectMs: number | null = null;
  {
    const t0 = performance.now();
    try {
      const ans = await dohQuery(dohUrl, "google.com", "A", timeoutMs, { nsid: true, freshConnection: true });
      connectMs = Math.round((performance.now() - t0) * 10) / 10;
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
  }

  // 2 — cached lookups on the warm connection.
  const cachedTimes: number[] = [];
  for (const name of LATENCY_CACHED_NAMES) {
    const t0 = performance.now();
    try {
      const ans = await dohQuery(dohUrl, name, "A", timeoutMs, { nsid: true });
      cachedTimes.push(performance.now() - t0);
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
  }

  // 2b — warm repeat: the same 8 names again, immediately. The
  // resolver holds these in cache by construction, so this round
  // measures the pure cache-hit path (v8).
  const warmTimes: number[] = [];
  for (const name of LATENCY_CACHED_NAMES) {
    const t0 = performance.now();
    try {
      const ans = await dohQuery(dohUrl, name, "A", timeoutMs, { nsid: true });
      warmTimes.push(performance.now() - t0);
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
  }

  // 3 — uncached lookups: fresh random nonexistent label per probe.
  const uncachedTimes: number[] = [];
  for (let i = 0; i < 6; i++) {
    const zone = LATENCY_UNCACHED_ZONES[i % LATENCY_UNCACHED_ZONES.length] as string;
    const name = `${randomLabel()}.${zone}`;
    const t0 = performance.now();
    try {
      const ans = await dohQuery(dohUrl, name, "A", timeoutMs, { nsid: true });
      // Any DNS answer (NXDOMAIN expected) is a successful probe —
      // only a transport failure counts against the run.
      void ans;
      uncachedTimes.push(performance.now() - t0);
      notePop(ans);
    } catch {
      failures++;
    } finally {
      onTick?.();
    }
  }

  const cached = latencyStats(cachedTimes);
  const warm = latencyStats(warmTimes);
  const uncached = latencyStats(uncachedTimes);
  return {
    median: cached.median,
    min: cached.min,
    p95: cached.p95,
    p90: cached.p90,
    warmMedian: warm.median,
    warmAnswered: warmTimes.length,
    connectMs,
    uncachedMedian: uncached.median,
    uncachedP95: uncached.p95,
    pop,
    probeFailures: failures,
    cachedAnswered: cachedTimes.length,
    samples: cachedTimes.length,
    probes: LATENCY_PROBES_TOTAL,
    errors: failures,
  };
}

interface DnssecResult {
  /** Full pass kept for back-compat (dnssec_pass column). */
  pass: boolean;
  /** v3 three-level outcome: pass = 10 pts, partial = 5, fail = 0. */
  level: "pass" | "partial" | "fail";
  points: number;
  detail: Array<{ domain: string; status: string }>;
  errors: number;
  total: number;
}

async function testDnssec(
  dohUrl: string,
  onTick?: () => void,
  opts?: {
    queryFn?: (name: string) => Promise<DnsAnswer>;
    /** Run the five checks through this pool (fast path: pacer at concurrency 2). */
    poolFn?: (domains: string[], fn: (d: string) => Promise<void>) => Promise<void>;
  },
): Promise<DnssecResult> {
  const baseQuery = opts?.queryFn ?? ((d: string) => dohQuery(dohUrl, d));
  const detail: Array<{ domain: string; status: string }> = [];
  let errors = 0;
  let validOk = 0;
  let invalidOk = 0;
  // One retry on transient transport errors before counting an error
  // (audit fix #4) — a single dropped packet must not fail DNSSEC.
  const queryWithRetry = async (d: string): Promise<DnsAnswer> => {
    try {
      return await baseQuery(d);
    } catch {
      return await baseQuery(d);
    }
  };
  const checkValid = async (d: string): Promise<void> => {
    try {
      const ans = await queryWithRetry(d);
      const ok = ans.rcode === 0 && hasRealA(ans);
      if (ok) validOk++;
      detail.push({
        domain: d,
        status: ok ? "resolved" : `rcode ${ans.rcode} ede=[${ans.ede.join(",")}] ips=[${ans.ips.slice(0, 3).join(",")}]`,
      });
    } catch {
      errors++;
      detail.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  };
  const checkInvalid = async (d: string): Promise<void> => {
    try {
      const ans = await queryWithRetry(d);
      const ok = ans.rcode === 2;
      if (ok) invalidOk++;
      detail.push({
        domain: d,
        status: ok ? "SERVFAIL" : `rcode ${ans.rcode} ede=[${ans.ede.join(",")}] ips=[${ans.ips.slice(0, 3).join(",")}]`,
      });
    } catch {
      errors++;
      detail.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  };
  if (opts?.poolFn) {
    await opts.poolFn(DNSSEC_VALID, checkValid);
    await opts.poolFn(DNSSEC_INVALID, checkInvalid);
  } else {
    for (const d of DNSSEC_VALID) await checkValid(d);
    for (const d of DNSSEC_INVALID) await checkInvalid(d);
  }
  // v3 softened DNSSEC (overhaul item 2): full pass = every valid domain
  // resolves AND every invalid domain SERVFAILs (10 pts); partial = no
  // valid domain broken but exactly one invalid domain slips through
  // (5 pts); anything else = fail (0).
  const positivesOk = validOk === DNSSEC_VALID.length;
  const level: DnssecResult["level"] =
    positivesOk && invalidOk === DNSSEC_INVALID.length
      ? "pass"
      : positivesOk && invalidOk === DNSSEC_INVALID.length - 1
        ? "partial"
        : "fail";
  return {
    pass: level === "pass",
    level,
    points: level === "pass" ? 10 : level === "partial" ? 5 : 0,
    detail,
    errors,
    total: DNSSEC_VALID.length + DNSSEC_INVALID.length,
  };
}

async function aaaaSpotCheck(
  dohUrl: string,
  onTick?: () => void,
  queryFn?: (name: string, qtype: "AAAA") => Promise<DnsAnswer>,
): Promise<Array<{ domain: string; status: string }>> {
  const q = queryFn ?? ((name: string, qtype: "AAAA") => dohQuery(dohUrl, name, qtype));
  const out: Array<{ domain: string; status: string }> = [];
  for (const d of ["google.com", "facebook.com", "cloudflare.com"]) {
    try {
      const ans = await q(d, "AAAA");
      const blocked = ans.ips.length > 0 && ans.ips.every(isSinkhole);
      out.push({ domain: d, status: blocked ? "blocked" : ans.ips.length > 0 ? "resolved" : `rcode ${ans.rcode}` });
    } catch {
      out.push({ domain: d, status: "error" });
    } finally {
      onTick?.();
    }
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Shared shapes                                                       */
/* ------------------------------------------------------------------ */

const providerSchema = z.object({
  key: z.string(),
  label: z.string(),
  group: z.string(),
  dohUrl: z.string(),
  ips: z.string(),
  dot: z.string(),
  note: z.string(),
  tier: z.string().nullable(),
  scope: z.string(),
  host_group: z.string(),
});

const runSchema = z.object({
  id: z.number(),
  provider_key: z.string(),
  label: z.string(),
  group_name: z.string(),
  doh_url: z.string(),
  is_custom: z.boolean(),
  is_baseline: z.boolean(),
  latency_median_ms: z.number().nullable(),
  latency_min_ms: z.number().nullable(),
  latency_p95_ms: z.number().nullable(),
  latency_uncached_median_ms: z.number().nullable(),
  latency_unreliable: z.number().nullable(),
  latency_note: z.string().nullable(),
  latency_uncached_p95_ms: z.number().nullable(),
  latency_connect_ms: z.number().nullable(),
  latency_p90_ms: z.number().nullable(),
  latency_warm_median_ms: z.number().nullable(),
  latency_pop: z.string().nullable(),
  latency_probe_failures: z.number().nullable(),
  ads_blocked: z.number(),
  ads_tested: z.number(),
  trackers_blocked: z.number(),
  trackers_tested: z.number(),
  malware_blocked: z.number(),
  malware_tested: z.number(),
  nrd_blocked: z.number(),
  nrd_tested: z.number(),
  tier1_blocked: z.number(),
  tier1_tested: z.number(),
  tier2_blocked: z.number(),
  tier2_tested: z.number(),
  tier1_errors: z.number(),
  tier2_errors: z.number(),
  churn_note: z.string().nullable(),
  dnssec_pass: z.boolean().nullable(),
  dnssec_level: z.string().nullable(),
  scoring_version: z.number(),
  runner_config_version: z.string(),
  throttle_retries: z.number(),
  cname_blocked: z.number().nullable(),
  cname_tested: z.number().nullable(),
  error_rate: z.number().nullable(),
  score: z.number().nullable(),
  security_score: z.number().nullable(),
  privacy_score: z.number().nullable(),
  performance_score: z.number().nullable(),
  band: z.string().nullable(),
  scope: z.string(),
  score_status: z.string(),
  degraded: z.boolean(),
  custom_blocked: z.number().nullable(),
  custom_tested: z.number().nullable(),
  sample_date: z.string(),
  sample_set_id: z.string(),
  status: z.string(),
  error: z.string().nullable(),
  created_at: z.string(),
});

type RunRow = typeof schema.testRuns.$inferSelect;

function runToApi(r: RunRow): z.infer<typeof runSchema> {
  return {
    id: r.id,
    provider_key: r.providerKey,
    label: r.label,
    group_name: r.groupName,
    doh_url: r.dohUrl,
    is_custom: r.isCustom === 1,
    is_baseline: r.isBaseline === 1,
    latency_median_ms: r.latencyMedianMs,
    latency_min_ms: r.latencyMinMs,
    latency_p95_ms: r.latencyP95Ms,
    latency_uncached_median_ms: r.latencyUncachedMedianMs,
    latency_unreliable: r.latencyUnreliable,
    latency_note: r.latencyNote,
    latency_uncached_p95_ms: r.latencyUncachedP95Ms,
    latency_connect_ms: r.latencyConnectMs,
    latency_p90_ms: r.latencyP90Ms,
    latency_warm_median_ms: r.latencyWarmMedianMs,
    latency_pop: r.latencyPop,
    latency_probe_failures: r.latencyProbeFailures,
    ads_blocked: r.adsBlocked,
    ads_tested: r.adsTested,
    trackers_blocked: r.trackersBlocked,
    trackers_tested: r.trackersTested,
    malware_blocked: r.malwareBlocked,
    malware_tested: r.malwareTested,
    nrd_blocked: r.nrdBlocked,
    nrd_tested: r.nrdTested,
    tier1_blocked: r.tier1Blocked,
    tier1_tested: r.tier1Tested,
    tier2_blocked: r.tier2Blocked,
    tier2_tested: r.tier2Tested,
    tier1_errors: r.tier1Errors,
    tier2_errors: r.tier2Errors,
    churn_note: r.churnNote,
    dnssec_pass: r.dnssecPass === null ? null : r.dnssecPass === 1,
    dnssec_level: r.dnssecLevel,
    scoring_version: r.scoringVersion,
    runner_config_version: r.runnerConfigVersion,
    throttle_retries: r.throttleRetries,
    cname_blocked: r.cnameBlocked,
    cname_tested: r.cnameTested,
    error_rate: r.errorRate,
    score: r.score,
    security_score: r.securityScore,
    privacy_score: r.privacyScore,
    performance_score: r.performanceScore,
    band: r.band,
    scope: r.scope || scopeForKey(r.providerKey.startsWith("custom:") ? undefined : r.providerKey, r.isCustom === 1),
    // Imported Dec 3 rows are methodology-v1 "legacy" runs (audit fix
    // #10) — older rows stored them as "incomplete"; normalize on read.
    score_status: r.isBaseline === 1 && (r.scoreStatus === "incomplete" || r.scoreStatus === "complete") ? "legacy" : r.scoreStatus,
    degraded: r.errorRate !== null && r.errorRate > 0.02 && r.errorRate <= 0.15,
    custom_blocked: r.customBlocked,
    custom_tested: r.customTested,
    sample_date: r.sampleDate,
    sample_set_id: r.sampleSetId,
    status: r.status,
    error: r.error,
    created_at: r.createdAt.toISOString(),
  };
}

const sampleInfoSchema = z.object({
  category: z.string(),
  valid_domains: z.number(),
  raw_count: z.number(),
  source_date: z.string(),
  fetched_at: z.string(),
});

const jobSchema = z.object({
  id: z.number(),
  provider_key: z.string(),
  label: z.string(),
  status: z.string(),
  kind: z.string(),
  phase: z.string(),
  queries_done: z.number(),
  queries_total: z.number(),
  run_id: z.number().nullable(),
  error: z.string().nullable(),
  runner_config_version: z.string(),
  throttle_retries: z.number(),
  sample_set_id: z.string(),
  created_at: z.string(),
  started_at: z.string().nullable(),
  finished_at: z.string().nullable(),
});

type JobRow = typeof schema.testJobs.$inferSelect;

function jobToApi(j: JobRow): z.infer<typeof jobSchema> {
  return {
    id: j.id,
    provider_key: j.providerKey,
    label: j.label,
    status: j.status,
    kind: j.kind,
    phase: j.phase,
    queries_done: j.queriesDone,
    queries_total: j.queriesTotal,
    run_id: j.runId,
    error: j.error,
    runner_config_version: j.runnerConfigVersion,
    throttle_retries: j.throttleRetries,
    sample_set_id: j.sampleSetId,
    created_at: j.createdAt.toISOString(),
    started_at: j.startedAt ? j.startedAt.toISOString() : null,
    finished_at: j.finishedAt ? j.finishedAt.toISOString() : null,
  };
}

// A running job whose heartbeat is older than this is a stalled or
// crashed worker (audit fix #2): the reaper fails it — it does NOT
// requeue it — so a crash can neither wedge the queue nor permanently
// block the provider through the dedupe check.
const STALE_HEARTBEAT_MS = 90 * 1000;

/** Sane cap on total pending queue depth (audit fix #13). */
const MAX_PENDING_JOBS = 60;

/* ------------------------------------------------------------------ */
/* Two-worker scheduler (speedup pass, Neon-reviewed)                  */
/*                                                                     */
/* Up to TWO queue workers run concurrently, but never two jobs from   */
/* the same host group, and a "legacy"-stamped job (enqueued before    */
/* the speedup deploy) always runs ALONE under the legacy parameters   */
/* — one pass keeps one runner config end to end. The Control D slot   */
/* is fed first whenever it frees up: its 18 endpoints are the         */
/* baseline's critical path, and a 3s cooldown separates consecutive   */
/* Control D jobs. Pick + claim are serialized through an in-process   */
/* mutex so two workers in this process can never claim two jobs of    */
/* the same host group in the same instant; the atomic queued→        */
/* running UPDATE remains the second line of defense.                  */
/* ------------------------------------------------------------------ */

const MAX_WORKERS = 2;
let activeWorkers = 0;

let claimChain: Promise<unknown> = Promise.resolve();
function withClaimLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = claimChain.then(fn, fn);
  claimChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

let lastControldFinishedAt = 0;
const CONTROLD_COOLDOWN_MS = 3000;

interface HostGroupRuntime {
  /** Circuit breaker: no job from this group may start before this. */
  pausedUntil: number;
  /** Next fast job in this group runs at 50% caps (breaker reopening). */
  halfOpen: boolean;
  /** Consecutive runs that ended at the AIMD concurrency floor. */
  floorStreak: number;
  /** Consecutive breaker trips — the second trip pauses 180s, not 60s. */
  trips: number;
}

const hostGroupRuntime = new Map<string, HostGroupRuntime>();

function groupRuntime(group: string): HostGroupRuntime {
  let rt = hostGroupRuntime.get(group);
  if (!rt) {
    rt = { pausedUntil: 0, halfOpen: false, floorStreak: 0, trips: 0 };
    hostGroupRuntime.set(group, rt);
  }
  return rt;
}

/** Circuit-breaker bookkeeping at the end of every fast job. */
function noteJobFinished(hostGroup: string, stats: RunThrottleStats | null): void {
  if (hostGroup === "controld") lastControldFinishedAt = Date.now();
  if (!stats) return;
  const rt = groupRuntime(hostGroup);
  rt.floorStreak = stats.endedAtFloor ? rt.floorStreak + 1 : 0;
  const tripped = stats.trippedBreaker || rt.floorStreak >= 2;
  if (tripped) {
    rt.trips++;
    rt.pausedUntil = Date.now() + (rt.trips >= 2 ? 180 * 1000 : 60 * 1000);
    rt.halfOpen = true;
    rt.floorStreak = 0;
  } else if (stats.throttleEvents < 2) {
    // A clean run after a half-open reopening restores full caps.
    rt.trips = 0;
  }
}

function parsePacerOverride(raw: string | null): (PacerCaps & { requeues?: number }) | null {
  if (!raw) return null;
  try {
    const o = JSON.parse(raw) as { concurrency?: number; qps?: number; burst?: number; requeues?: number };
    if (typeof o.concurrency === "number" && typeof o.qps === "number" && typeof o.burst === "number") {
      return { concurrency: o.concurrency, qps: o.qps, burst: o.burst, requeues: o.requeues ?? 0 };
    }
  } catch { /* malformed override: ignore */ }
  return null;
}

function hostGroupOfJob(job: JobRow): string {
  if (job.isCustom === 1) return "custom";
  return CATALOG.find((p) => p.key === job.providerKey)?.hostGroup ?? "other";
}

async function resolveQueueTarget(ctx: Ctx, args: { providerKey?: string; dohUrl?: string; label?: string }): Promise<RunTarget> {
  if (args.providerKey) {
    const def = CATALOG.find((p) => p.key === args.providerKey);
    if (!def) throw new Error(`Unknown provider: ${args.providerKey}`);
    return { def, dohUrl: def.dohUrl, label: def.label, groupName: def.group, isCustom: 0, hostGroup: def.hostGroup };
  }
  if (args.dohUrl) {
    await assertSafeDohUrl(ctx, args.dohUrl);
    const parsed = new URL(args.dohUrl);
    return {
      dohUrl: args.dohUrl,
      label: args.label && args.label.length > 0 ? args.label : parsed.hostname,
      groupName: "custom",
      isCustom: 1,
      hostGroup: "custom",
    };
  }
  throw new Error("Give a providerKey or a custom dohUrl.");
}

/** Interleave host groups (audit fix #9): round-robin across groups so
 *  a baseline pass never runs one operator's endpoints back-to-back. */
function interleaveByHostGroup<T>(items: T[], groupOf: (item: T) => string = (item) => (item as { hostGroup: string }).hostGroup): T[] {
  const buckets = new Map<string, T[]>();
  for (const it of items) {
    const arr = buckets.get(groupOf(it));
    if (arr) arr.push(it);
    else buckets.set(groupOf(it), [it]);
  }
  const out: T[] = [];
  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const arr of buckets.values()) {
      const next = arr.shift();
      if (next) {
        out.push(next);
        progressed = true;
      }
    }
  }
  return out;
}

const detailEntrySchema = z.object({
  domain: z.string(),
  status: z.string(),
  rcode: z.number().optional(),
  ede: z.array(z.number()).optional(),
  ips: z.array(z.string()).optional(),
  source: z.string().optional(),
  canaryRcode: z.number().nullable().optional(),
});
const runDetailSchema = z.object({
  ads: z.array(detailEntrySchema),
  trackers: z.array(detailEntrySchema),
  malware: z.array(detailEntrySchema),
  malware_phish: z.array(detailEntrySchema),
  malware_c2: z.array(detailEntrySchema),
  nrd: z.array(detailEntrySchema),
  custom: z.array(detailEntrySchema),
  overblock1: z.array(detailEntrySchema),
  overblock2: z.array(detailEntrySchema),
  cname: z.array(detailEntrySchema),
  dnssec: z.array(detailEntrySchema),
  aaaa: z.array(detailEntrySchema),
});
type RunDetail = z.infer<typeof runDetailSchema>;

function normalizeDetail(raw: unknown): RunDetail {
  const d = (raw ?? {}) as Partial<Record<keyof RunDetail, RunDetail[keyof RunDetail]>>;
  const empty: RunDetail["ads"] = [];
  return {
    ads: d.ads ?? empty,
    trackers: d.trackers ?? empty,
    malware: d.malware ?? empty,
    malware_phish: d.malware_phish ?? empty,
    malware_c2: d.malware_c2 ?? empty,
    nrd: d.nrd ?? empty,
    custom: d.custom ?? empty,
    overblock1: d.overblock1 ?? empty,
    overblock2: d.overblock2 ?? empty,
    cname: d.cname ?? empty,
    dnssec: d.dnssec ?? empty,
    aaaa: d.aaaa ?? empty,
  };
}

/* ------------------------------------------------------------------ */
/* Run core (shared by runTest and baselineAll)                        */
/* ------------------------------------------------------------------ */

interface RunTarget {
  def?: ProviderDef;
  dohUrl: string;
  label: string;
  groupName: string;
  isCustom: number;
  hostGroup: string;
}

export interface RunProgress {
  phase: string;
  done: number;
  total: number;
}

async function executeRun(
  ctx: Ctx,
  target: RunTarget,
  sets: SampleSet[],
  customDomains?: string[],
  onProgress?: (p: RunProgress) => void,
  config: RunnerConfig = LEGACY_RUNNER,
  onStats?: (s: RunThrottleStats) => void,
): Promise<RunRow> {
  activeRunExecutions++;
  try {
    return await executeRunInner(ctx, target, sets, customDomains, onProgress, config, onStats);
  } finally {
    activeRunExecutions--;
  }
}

// Hard per-job wall-clock cap (audit fix #1): a tarpitting endpoint
// cannot wedge a queue worker for longer than this. Fast runs get a
// larger budget because spec-compliant throttle backoff (Retry-After
// up to 15s, three retries) can legitimately stretch a throttled run.
const JOB_WALL_CLOCK_MS = 4 * 60 * 1000;
const JOB_WALL_CLOCK_FAST_MS = 8 * 60 * 1000;

async function executeRunInner(
  ctx: Ctx,
  target: RunTarget,
  sets: SampleSet[],
  customDomains?: string[],
  onProgress?: (p: RunProgress) => void,
  config: RunnerConfig = LEGACY_RUNNER,
  onStats?: (s: RunThrottleStats) => void,
): Promise<RunRow> {
  const db = ctx.db<typeof schema>();
  const { dohUrl } = target;
  const runStartedAt = Date.now();
  // Re-validate custom endpoints at run start (audit fix #1): a hostname
  // that rebound to an internal address since enqueue is caught here.
  if (target.isCustom === 1) await assertSafeDohUrl(ctx, dohUrl);

  const byCat = new Map(sets.map((s) => [s.category, s]));
  const sampleDate = byCat.get("malware")?.sourceDate ?? byCat.get("nrd")?.sourceDate ?? "";
  const setId = sampleSetId(sets);

  // Progress accounting: 1 probe + every category's domains + 5 DNSSEC +
  // 3 AAAA + 23 dedicated latency probes (1 connect + 8 cached +
  // 8 warm repeat + 6 uncached; +3 warm-up queries on the fast path).
  const size = (cat: string) => byCat.get(cat)?.domains.length ?? 0;
  let total =
    1 + size("ads") + size("trackers") + size("malware") + size("nrd") +
    size("overblock1") + size("overblock2") + size("cname") + 5 + 3 + LATENCY_PROBES_TOTAL +
    (config.version === "fast" ? 3 : 0);
  let done = 0;
  let phase = "Checking endpoint";
  const wallClockMs = config.version === "fast" ? JOB_WALL_CLOCK_FAST_MS : JOB_WALL_CLOCK_MS;
  const tick = () => {
    done++;
    onProgress?.({ phase, done, total });
  };
  const setPhase = (p: string) => {
    if (Date.now() - runStartedAt > wallClockMs) {
      throw new Error(`Run exceeded the ${wallClockMs / 60000}-minute wall-clock cap and was aborted (endpoint too slow).`);
    }
    phase = p;
    onProgress?.({ phase, done, total });
  };

  try {
    const probe = await dohQuery(dohUrl, "example.com", "A", config.queryTimeoutMs);
    if (!hasRealA(probe)) {
      throw new Error("Endpoint returned no real A record for example.com — treating it as unreachable or not a DoH resolver.");
    }
  } catch (e) {
    if (e instanceof Error && e.message.includes("no real A record")) throw e;
    const hint = dohUrl.includes("quad9")
      ? " Quad9's DoH service requires HTTP/2 and rejects this server's HTTP/1.1 requests (HTTP 505 / connection reset), so Quad9 cannot be measured from here — it is not a zero score."
      : dohUrl.includes("dns4eu")
        ? " DNS4EU did not complete a TLS handshake from this server's network; it is unreachable from here right now, not scored zero."
        : "";
    throw new Error(`Endpoint did not answer a DNS query: ${e instanceof Error ? e.message : String(e)}.${hint}`);
  }
  tick();

  let ads: CategoryResult;
  let trackers: CategoryResult;
  let malware: CategoryResult;
  let nrd: CategoryResult;
  let tier1: CategoryResult;
  let tier2: CategoryResult;
  let cname: CategoryResult;
  let dnssec: DnssecResult;
  let aaaa: Array<{ domain: string; status: string }>;
  let custom: CategoryResult | null = null;
  let latency: LatencyResult;
  let engine: FastEngine | null = null;
  // Legacy runs predate the quiet lock; their reliability rule (another
  // run in flight) is unchanged. Fast runs rely on the lock instead.
  let latencyLockHeld = true;

  if (config.version === "fast") {
    /* ------------------------- fast path ------------------------- */
    engine = new FastEngine(dohUrl, config.bulk, config.queryTimeoutMs);
    const eng = engine;
    const engineQuery = (name: string) => eng.query(name);
    const emptyCat = (): CategoryResult => ({ blocked: 0, tested: 0, errors: 0, total: 0, detail: [] });

    // Warm-up (2–3 throwaway queries): the precision tier starts on a
    // warm connection pool instead of paying cold-handshake noise.
    setPhase("Warming up");
    for (const w of ["google.com", "example.org", "www.amazon.com"]) {
      try {
        await eng.query(w);
      } catch { /* warm-up is best-effort */ }
      tick();
    }

    // Precision tier FIRST (Neon speedup item 1): small denominators
    // get a clean rate-limit window before the bulk pool starts.
    const canaryPrecision = await checkRefusedCanary(dohUrl, engineQuery);
    setPhase("Overblocking check");
    tier1 = await testCategoryFast(eng, byCat.get("overblock1")?.domains ?? [], config.precisionConcurrency, canaryPrecision, tick, byCat.get("overblock1")?.sources);
    tier2 = await testCategoryFast(eng, byCat.get("overblock2")?.domains ?? [], config.precisionConcurrency, canaryPrecision, tick, byCat.get("overblock2")?.sources);
    setPhase("CNAME cloaking");
    cname = await testCategoryFast(eng, byCat.get("cname")?.domains ?? [], config.fineConcurrency, canaryPrecision, tick, byCat.get("cname")?.sources);
    setPhase("DNSSEC");
    dnssec = await testDnssec(dohUrl, tick, {
      queryFn: engineQuery,
      poolFn: async (domains, fn) => {
        await pooledDynamic(
          domains,
          { maxInFlight: () => eng.pacer.maxInFlight(config.fineConcurrency), beforeDispatch: () => eng.pacer.acquire() },
          async (d) => {
            await fn(d);
          },
        );
      },
    });
    setPhase("IPv6 spot-check");
    aaaa = await aaaaSpotCheck(dohUrl, tick, (name, qtype) => eng.query(name, qtype));

    // Bulk tier: the four suites (+ custom domains) flattened and
    // shuffled into ONE pool at the host-group cap.
    setPhase("Blocking suites (ads · trackers · malware · NRD)");
    const bulkCats: Array<{ cat: string; domains: string[]; sources?: Record<string, string> }> = [
      { cat: "ads", domains: byCat.get("ads")?.domains ?? [], sources: byCat.get("ads")?.sources },
      { cat: "trackers", domains: byCat.get("trackers")?.domains ?? [], sources: byCat.get("trackers")?.sources },
      { cat: "malware", domains: byCat.get("malware")?.domains ?? [], sources: byCat.get("malware")?.sources },
      { cat: "nrd", domains: byCat.get("nrd")?.domains ?? [], sources: byCat.get("nrd")?.sources },
    ];
    if (customDomains && customDomains.length > 0) {
      const cleaned = [...new Set(customDomains.map((d) => d.toLowerCase().replace(/\.$/, "")))];
      const valid = await validateWithControls(cleaned);
      total += valid.length;
      onProgress?.({ phase, done, total });
      bulkCats.push({ cat: "custom", domains: valid });
    }
    const canaryBulk = await checkRefusedCanary(dohUrl, engineQuery);
    const bulk = await testBulkFast(eng, bulkCats, config.bulk.concurrency, canaryBulk, tick);
    ads = bulk.get("ads") ?? emptyCat();
    trackers = bulk.get("trackers") ?? emptyCat();
    malware = bulk.get("malware") ?? emptyCat();
    nrd = bulk.get("nrd") ?? emptyCat();
    custom = bulk.get("custom") ?? null;

    // Dedicated latency phase under the global quiet lock: the other
    // worker's pacer pauses NEW dispatches until the probes finish,
    // so the measurement is taken in genuine quiet (Neon item 4).
    // The whole three-part suite (connect + cached + uncached) runs
    // inside the lock, sequentially, on direct queries — never
    // through the pacer, never parallelized against itself.
    setPhase("Latency (connect · cached · uncached)");
    latencyLockHeld = await acquireLatencyLock(eng.pacer.owner, 15000);
    try {
      latency = await measureLatencySuite(dohUrl, config.queryTimeoutMs, tick);
    } finally {
      if (latencyLockHeld) releaseLatencyLock(eng.pacer.owner);
    }
  } else {
    /* ------------------------- legacy path ------------------------ */
    setPhase("Ads");
    ads = await testCategory(dohUrl, byCat.get("ads")?.domains ?? [], tick, byCat.get("ads")?.sources);
    setPhase("Trackers");
    trackers = await testCategory(dohUrl, byCat.get("trackers")?.domains ?? [], tick, byCat.get("trackers")?.sources);
    setPhase("Malware / phishing");
    malware = await testCategory(dohUrl, byCat.get("malware")?.domains ?? [], tick, byCat.get("malware")?.sources);
    setPhase("Newly registered");
    nrd = await testCategory(dohUrl, byCat.get("nrd")?.domains ?? [], tick, byCat.get("nrd")?.sources);
    setPhase("Overblocking check");
    tier1 = await testCategory(dohUrl, byCat.get("overblock1")?.domains ?? [], tick, byCat.get("overblock1")?.sources);
    tier2 = await testCategory(dohUrl, byCat.get("overblock2")?.domains ?? [], tick, byCat.get("overblock2")?.sources);
    setPhase("CNAME cloaking");
    cname = await testCategory(dohUrl, byCat.get("cname")?.domains ?? [], tick, byCat.get("cname")?.sources);
    setPhase("DNSSEC");
    dnssec = await testDnssec(dohUrl, tick);
    setPhase("IPv6 spot-check");
    aaaa = await aaaaSpotCheck(dohUrl, tick);

    if (customDomains && customDomains.length > 0) {
      setPhase("Custom domains");
      const cleaned = [...new Set(customDomains.map((d) => d.toLowerCase().replace(/\.$/, "")))];
      const valid = await validateWithControls(cleaned);
      total += valid.length;
      onProgress?.({ phase, done, total });
      custom = await testCategory(dohUrl, valid, tick);
    }

    // Dedicated latency phase — deliberately LAST and separate: nothing
    // from the blocking suites feeds these numbers.
    setPhase("Latency (connect · cached · uncached)");
    latency = await measureLatencySuite(dohUrl, config.queryTimeoutMs, tick);
  }

  // Reliability: a latency phase that ran while the server was busy with
  // another run or a sample rebuild — or whose timings are wildly
  // inconsistent with themselves — was measured under load. Flag it and
  // exclude Performance points instead of scoring noise as zero. On the
  // fast path the quiet lock replaces the "another run" heuristic: a
  // held lock means the other worker was verifiably not dispatching.
  const loadReasons: string[] = [];
  if (config.version === "legacy" && activeRunExecutions > 1) loadReasons.push("another test was running at the same time");
  if (config.version === "fast" && !latencyLockHeld) {
    loadReasons.push("the latency quiet lock could not be held — the other test worker kept dispatching queries through this latency phase");
  }
  if (sampleBuildsInFlight > 0) loadReasons.push("the domain sample sets were being rebuilt");
  if (
    latency.median !== null && latency.min !== null && latency.min > 0 &&
    latency.median >= 250 && latency.median > 5 * latency.min
  ) {
    loadReasons.push(`timings were wildly inconsistent (min ${latency.min} ms vs median ${latency.median} ms)`);
  }
  // DNS Robot honesty rule: medians are computed over answered probes
  // only, and if fewer than half the cached probes answered at all,
  // there is no honest headline number — the whole latency result is
  // unreliable, with the failure count on the record.
  if (latency.cachedAnswered < LATENCY_CACHED_NAMES.length / 2) {
    loadReasons.push(`only ${latency.cachedAnswered} of ${LATENCY_CACHED_NAMES.length} cached latency probes answered (${latency.probeFailures} of ${latency.probes} latency probes failed in total)`);
  }
  const latencyUnreliable = loadReasons.length > 0;
  const latencyReason = latencyUnreliable ? loadReasons.join("; ") : null;

  // Scored error rate (audit fix #6): ONLY the scored suites count —
  // ads, trackers, malware, NRD, overblock T1/T2, DNSSEC, and the
  // dedicated latency probes. CNAME-cloaking, the AAAA spot-check, and
  // custom-domain errors are informational and never move the
  // Degraded/Unreliable thresholds.
  const scoredCats = [ads, trackers, malware, nrd, tier1, tier2];
  const totalQueries = scoredCats.reduce((s, c) => s + c.total, 0) + cname.total + (custom?.total ?? 0) + latency.probes + dnssec.total;
  const scoredQueries = scoredCats.reduce((s, c) => s + c.total, 0) + latency.probes + dnssec.total;
  const scoredErrors = scoredCats.reduce((s, c) => s + c.errors, 0) + latency.errors + dnssec.errors;
  const errorRate = scoredQueries > 0 ? scoredErrors / scoredQueries : 0;
  const totalErrors = scoredErrors + cname.errors + (custom?.errors ?? 0);

  // Abort guard (Neon speedup item 3): a fast run that still ended
  // with >5% unrecovered rate-limit responses was throttled too hard
  // to score honestly — publish nothing; the queue worker re-queues
  // it once at reduced speed. Throttle retries that SUCCEEDED never
  // reach this check and never touch the error rate above.
  if (engine) {
    const stats = engine.pacer.stats();
    onStats?.(stats);
    if (stats.finalQueries > 0 && stats.unrecovered429 / stats.finalQueries > 0.05) {
      throw new ThrottledAbortError(
        `THROTTLED_ABORT: ${stats.unrecovered429} of ${stats.finalQueries} queries ended in unrecovered rate-limit responses (${Math.round((stats.unrecovered429 / stats.finalQueries) * 1000) / 10}%) despite backoff — no score was published for this run.`,
        stats,
      );
    }
  }

  const isControl = target.def ? CONTROL_KEYS.has(target.def.key) : false;
  const runScope = scopeForKey(target.def?.key, target.isCustom === 1);
  const scored = computeScore({
    isControl,
    track: trackForScope(runScope),
    malwareBlocked: malware.blocked, malwareTested: malware.tested,
    adsBlocked: ads.blocked, adsTested: ads.tested,
    trackersBlocked: trackers.blocked, trackersTested: trackers.tested,
    nrdBlocked: nrd.blocked, nrdTested: nrd.tested,
    tier1Blocked: tier1.blocked, tier2Blocked: tier2.blocked,
    overblockTested: tier1.tested + tier2.tested,
    dnssecPoints: dnssec.points,
    errorRate,
  });

  const phishSet = new Set(byCat.get("malware_phish")?.domains ?? []);
  const c2Set = new Set(byCat.get("malware_c2")?.domains ?? []);
  const detail: RunDetail = {
    ads: ads.detail,
    trackers: trackers.detail,
    malware: malware.detail,
    malware_phish: malware.detail.filter((e) => phishSet.has(e.domain)),
    malware_c2: malware.detail.filter((e) => c2Set.has(e.domain)),
    nrd: nrd.detail,
    custom: custom?.detail ?? [],
    overblock1: tier1.detail,
    overblock2: tier2.detail,
    cname: cname.detail,
    dnssec: dnssec.detail,
    aaaa,
  };

  const inserted = await db
    .insert(schema.testRuns)
    .values({
      providerKey: target.def?.key ?? `custom:${dohUrl}`,
      label: target.label,
      groupName: target.groupName,
      dohUrl,
      isCustom: target.isCustom,
      isBaseline: 0,
      latencyMedianMs: latency.median,
      latencyMinMs: latency.min,
      latencyP95Ms: latency.p95,
      latencyUncachedMedianMs: latency.uncachedMedian,
      latencyUncachedP95Ms: latency.uncachedP95,
      latencyConnectMs: latency.connectMs,
      latencyP90Ms: latency.p90,
      latencyWarmMedianMs: latency.warmMedian,
      latencyPop: latency.pop,
      latencyProbeFailures: latency.probeFailures,
      latencyUnreliable: latencyUnreliable ? 1 : 0,
      latencyNote: latencyReason,
      adsBlocked: ads.blocked,
      adsTested: ads.tested,
      trackersBlocked: trackers.blocked,
      trackersTested: trackers.tested,
      malwareBlocked: malware.blocked,
      malwareTested: malware.tested,
      nrdBlocked: nrd.blocked,
      nrdTested: nrd.tested,
      tier1Blocked: tier1.blocked,
      tier1Tested: tier1.tested,
      tier2Blocked: tier2.blocked,
      tier2Tested: tier2.tested,
      // Resolution failures on should-resolve domains are a distinct
      // signal (audit fix #5), stored and shown — never silently
      // dropped from the record even though they're not "blocks".
      tier1Errors: tier1.errors,
      tier2Errors: tier2.errors,
      dnssecPass: dnssec.pass ? 1 : 0,
      dnssecLevel: dnssec.level,
      scoringVersion: 3,
      runnerConfigVersion: config.version,
      throttleRetries: engine?.pacer.throttleRetries ?? 0,
      cnameBlocked: cname.tested > 0 ? cname.blocked : null,
      cnameTested: cname.tested > 0 ? cname.tested : null,
      errorRate: Math.round(errorRate * 10000) / 10000,
      errorCount: totalErrors,
      totalQueries,
      score: scored.score,
      securityScore: scored.security,
      privacyScore: scored.privacy,
      performanceScore: scored.performance,
      band: scored.band,
      scope: runScope,
      scoreStatus: scored.status,
      customBlocked: custom ? custom.blocked : null,
      customTested: custom ? custom.tested : null,
      sampleDate,
      sampleSetId: setId,
      detailJson: JSON.stringify(detail),
      status: scored.status === "unreliable" ? "unreliable" : "complete",
      error: null,
    })
    .returning();
  const row = inserted[0];
  if (!row) throw new Error("executeRun: insert returned no rows");
  return row;
}

/* ------------------------------------------------------------------ */
/* Baseline (measured Dec 3, 2026; denominators ads 14, trackers 14,   */
/* malware 21, NRD 33; no latency/DNSSEC/overblock → Incomplete under  */
/* the v2 methodology, which is correct: fresh runs supersede them.)   */
/* ------------------------------------------------------------------ */

const BASELINE_DATE = "2026-12-03";
const BASELINE: Array<{
  key: string;
  ads: [number, number];
  trackers: [number, number];
  malware: [number, number];
  nrd: [number, number];
}> = [
  { key: "cloudflare", ads: [0, 14], trackers: [0, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "cloudflare-security", ads: [0, 14], trackers: [0, 14], malware: [14, 21], nrd: [0, 33] },
  { key: "cloudflare-family", ads: [0, 14], trackers: [0, 14], malware: [14, 21], nrd: [1, 33] },
  { key: "google", ads: [0, 14], trackers: [0, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "adguard", ads: [9, 14], trackers: [11, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "adguard-family", ads: [9, 14], trackers: [11, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "controld-p1", ads: [0, 14], trackers: [0, 14], malware: [7, 21], nrd: [0, 33] },
  { key: "controld-p2", ads: [11, 14], trackers: [12, 14], malware: [7, 21], nrd: [0, 33] },
  { key: "hagezi-pro", ads: [10, 14], trackers: [13, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "hagezi-ultimate", ads: [13, 14], trackers: [14, 14], malware: [1, 21], nrd: [0, 33] },
  { key: "cleanbrowsing-security", ads: [0, 14], trackers: [0, 14], malware: [6, 21], nrd: [0, 33] },
  { key: "cleanbrowsing-family", ads: [1, 14], trackers: [1, 14], malware: [6, 21], nrd: [0, 33] },
  { key: "opendns", ads: [0, 14], trackers: [0, 14], malware: [4, 21], nrd: [1, 33] },
  { key: "opendns-familyshield", ads: [0, 14], trackers: [0, 14], malware: [4, 21], nrd: [1, 33] },
];

/* ------------------------------------------------------------------ */
/* Queue worker internals                                              */
/* ------------------------------------------------------------------ */

/** Fail running jobs whose heartbeat went stale (audit fix #2). */
async function reapStaleJobs(ctx: Ctx): Promise<void> {
  const db = ctx.db<typeof schema>();
  const now = Date.now();
  const runningRows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.status, "running"));
  for (const j of runningRows) {
    const hb = j.heartbeatAt?.getTime() ?? j.startedAt?.getTime() ?? 0;
    if (now - hb > STALE_HEARTBEAT_MS) {
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Failed",
          error: "Worker stalled/crashed — no heartbeat for over 90 seconds. The job was failed so the queue can move on; re-run the test.",
          finishedAt: new Date(),
        })
        .where(and(eq(schema.testJobs.id, j.id), eq(schema.testJobs.status, "running")));
    }
  }
}

/**
 * Mid-pass churn check (audit fix #8): after a baseline job, re-validate
 * a spread of its malware/NRD sample against both controls; domains that
 * died mid-pass are noted on the run (informational — scores stand,
 * because every provider in the pass faces the same set at its slot).
 */
async function churnNoteFor(sets: SampleSet[]): Promise<string | null> {
  try {
    const probe: string[] = [];
    for (const cat of ["malware", "nrd"]) {
      const s = sets.find((x) => x.category === cat);
      if (s) probe.push(...spreadSample(s.domains, 15));
    }
    if (probe.length === 0) return null;
    const alive = await validateWithControls(probe);
    const died = probe.length - alive.length;
    if (died === 0) return null;
    return `Sample churn: ${died} of ${probe.length} re-checked malware/NRD domains no longer resolved on both controls by the end of this run — short-lived phishing/NRD domains die mid-pass; treat small score gaps cautiously.`;
  } catch {
    return null;
  }
}

type ClaimResult = { job: JobRow; queueEmpty: false; waitMs: number } | { job: null; queueEmpty: boolean; waitMs: number };

/**
 * Pick the next claimable job and atomically flip it to running. Runs
 * inside the claim mutex. Rules (Neon speedup items 1 + 5):
 *  - a legacy job runs ALONE (nothing else running, and while one
 *    runs, nothing else starts) under the legacy parameters;
 *  - at most MAX_WORKERS fast jobs, never two from the same host group;
 *  - a circuit-broken host group is skipped until its pause expires;
 *  - the Control D slot is fed FIRST when free (critical path), with a
 *    3s cooldown between consecutive Control D jobs — another group
 *    may use the wait, otherwise the worker sleeps it out.
 */
async function pickAndClaim(ctx: Ctx): Promise<ClaimResult> {
  const db = ctx.db<typeof schema>();
  const queuedRows = await db
    .select()
    .from(schema.testJobs)
    .where(eq(schema.testJobs.status, "queued"))
    .orderBy(asc(schema.testJobs.id));
  if (queuedRows.length === 0) return { job: null, queueEmpty: true, waitMs: 0 };
  const runningRows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.status, "running"));
  const now = Date.now();
  const fresh = runningRows.filter((j) => {
    const hb = j.heartbeatAt?.getTime() ?? j.startedAt?.getTime() ?? 0;
    return now - hb < STALE_HEARTBEAT_MS;
  });

  const claim = async (job: JobRow): Promise<ClaimResult> => {
    // Atomic claim: only the invocation that flips queued → running
    // owns the job (audit fix #2).
    const claimed = await db
      .update(schema.testJobs)
      .set({ status: "running", startedAt: new Date(), heartbeatAt: new Date(), phase: "Preparing samples" })
      .where(and(eq(schema.testJobs.id, job.id), eq(schema.testJobs.status, "queued")))
      .returning({ id: schema.testJobs.id });
    if (claimed.length === 0) return { job: null, queueEmpty: false, waitMs: 250 };
    return { job, queueEmpty: false, waitMs: 0 };
  };

  if (fresh.some((j) => j.runnerConfigVersion === "legacy")) {
    return { job: null, queueEmpty: false, waitMs: 1000 };
  }
  const firstLegacy = queuedRows.find((j) => j.runnerConfigVersion === "legacy");
  if (firstLegacy) {
    if (fresh.length > 0) return { job: null, queueEmpty: false, waitMs: 1000 };
    return claim(firstLegacy);
  }
  if (fresh.length >= MAX_WORKERS) return { job: null, queueEmpty: false, waitMs: 1000 };

  const runningGroups = new Set(fresh.map(hostGroupOfJob));
  const groupFree = (g: string) => !runningGroups.has(g);
  const groupPaused = (g: string) => groupRuntime(g).pausedUntil > Date.now();

  const cdJob = queuedRows.find((j) => hostGroupOfJob(j) === "controld");
  if (cdJob && groupFree("controld") && !groupPaused("controld")) {
    const sinceFinish = lastControldFinishedAt === 0 ? Number.POSITIVE_INFINITY : Date.now() - lastControldFinishedAt;
    if (sinceFinish >= CONTROLD_COOLDOWN_MS) return claim(cdJob);
    const alt = queuedRows.find((j) => {
      const g = hostGroupOfJob(j);
      return g !== "controld" && groupFree(g) && !groupPaused(g);
    });
    if (alt) return claim(alt);
    return { job: null, queueEmpty: false, waitMs: Math.max(250, CONTROLD_COOLDOWN_MS - sinceFinish) };
  }
  const next = queuedRows.find((j) => {
    const g = hostGroupOfJob(j);
    return groupFree(g) && !groupPaused(g);
  });
  if (next) return claim(next);
  return { job: null, queueEmpty: false, waitMs: 1000 };
}

async function runOneJob(ctx: Ctx, job: JobRow, setsCache: Map<string, SampleSet[]>): Promise<void> {
  const db = ctx.db<typeof schema>();
  const def = job.isCustom === 1 ? undefined : CATALOG.find((p) => p.key === job.providerKey);
  const target: RunTarget =
    job.isCustom === 1
      ? { dohUrl: job.dohUrl, label: job.label, groupName: "custom", isCustom: 1, hostGroup: "custom" }
      : { def, dohUrl: job.dohUrl, label: job.label, groupName: def?.group ?? "custom", isCustom: 0, hostGroup: def?.hostGroup ?? "other" };

  // Runner config pinned at enqueue: legacy jobs execute under the
  // legacy parameters even on the new code (Neon speedup item 7).
  const override = parsePacerOverride(job.pacerOverride);
  let config: RunnerConfig;
  if (job.runnerConfigVersion === "legacy") {
    config = LEGACY_RUNNER;
  } else {
    const rt = groupRuntime(target.hostGroup);
    const half = rt.halfOpen;
    if (half) rt.halfOpen = false; // consumed by this job
    config = fastRunnerFor(target.hostGroup, override, half);
  }

  let lastWrite = 0;
  let lastPhase = "";
  const writeProgress = async (p: RunProgress, force = false) => {
    const t = Date.now();
    if (!force && p.phase === lastPhase && t - lastWrite < 1500) return;
    lastWrite = t;
    lastPhase = p.phase;
    try {
      await db
        .update(schema.testJobs)
        .set({ phase: p.phase, queriesDone: p.done, queriesTotal: p.total, heartbeatAt: new Date() })
        .where(eq(schema.testJobs.id, job.id));
    } catch { /* progress is best-effort; the run itself matters */ }
  };

  const statsBox: { current: RunThrottleStats | null } = { current: null };
  try {
    await writeProgress({ phase: "Preparing samples", done: 0, total: 0 }, true);
    // Pinned snapshot: the job runs against the set captured at
    // enqueue time, never a newer one (audit fix #3).
    let sets = setsCache.get(job.sampleSetId);
    if (!sets) {
      sets = await getSamples(ctx, false, job.sampleSetId || undefined);
      setsCache.set(job.sampleSetId, sets);
    }
    const customDomains = job.customDomainsJson ? (JSON.parse(job.customDomainsJson) as string[]) : undefined;
    const row = await executeRun(
      ctx,
      target,
      sets,
      customDomains,
      (p) => {
        void writeProgress(p);
      },
      config,
      (s) => {
        statsBox.current = s;
      },
    );
    if (job.kind === "baseline") {
      const note = await churnNoteFor(sets);
      if (note) {
        await db.update(schema.testRuns).set({ churnNote: note }).where(eq(schema.testRuns.id, row.id));
      }
    }
    await db
      .update(schema.testJobs)
      .set({
        status: "complete",
        phase: "Done",
        runId: row.id,
        queriesDone: row.totalQueries,
        queriesTotal: row.totalQueries,
        throttleRetries: row.throttleRetries,
        finishedAt: new Date(),
        heartbeatAt: new Date(),
      })
      .where(eq(schema.testJobs.id, job.id));
    if (config.version === "fast") noteJobFinished(target.hostGroup, statsBox.current);
    else if (target.hostGroup === "controld") lastControldFinishedAt = Date.now();
  } catch (e) {
    if (e instanceof ThrottledAbortError) {
      // Abort guard: no score was published. Re-queue ONCE at the tail
      // at reduced speed (3 concurrent / 8 QPS); a second abort is final.
      const requeues = override?.requeues ?? 0;
      const willRequeue = requeues < 1;
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Throttled — no score published",
          error:
            e.message +
            (willRequeue
              ? " It has been re-queued once at the tail of the queue at reduced speed (3 concurrent / 8 QPS)."
              : " This was already the reduced-speed re-run, so it was not re-queued again."),
          throttleRetries: e.stats.throttleRetries,
          finishedAt: new Date(),
          heartbeatAt: new Date(),
        })
        .where(eq(schema.testJobs.id, job.id));
      if (willRequeue) {
        await db.insert(schema.testJobs).values({
          providerKey: job.providerKey,
          label: job.label,
          dohUrl: job.dohUrl,
          isCustom: job.isCustom,
          kind: job.kind,
          status: "queued",
          sampleSetId: job.sampleSetId,
          customHash: job.customHash,
          customDomainsJson: job.customDomainsJson,
          runnerConfigVersion: "fast",
          pacerOverride: JSON.stringify({ concurrency: 3, qps: 8, burst: 3, requeues: requeues + 1 }),
        });
      }
      noteJobFinished(target.hostGroup, e.stats);
    } else {
      await db
        .update(schema.testJobs)
        .set({
          status: "failed",
          phase: "Failed",
          error: e instanceof Error ? e.message : String(e),
          throttleRetries: statsBox.current?.throttleRetries ?? job.throttleRetries,
          finishedAt: new Date(),
          heartbeatAt: new Date(),
        })
        .where(eq(schema.testJobs.id, job.id));
      if (config.version === "fast") noteJobFinished(target.hostGroup, statsBox.current);
      else if (target.hostGroup === "controld") lastControldFinishedAt = Date.now();
    }
  }
  ctx.invalidateQueries();
}

async function drainQueue(ctx: Ctx): Promise<{ processed: number; busy: boolean }> {
  const setsCache = new Map<string, SampleSet[]>();
  let processed = 0;
  let idleWaits = 0;
  for (;;) {
    await reapStaleJobs(ctx);
    // Maintenance exclusivity: never START a job while a sample-set
    // rebuild is in flight (a rebuild triggered inside a running job
    // is part of that job, not maintenance).
    if (sampleBuildsInFlight > 0) {
      if (++idleWaits > 30) break;
      await sleep(1000);
      continue;
    }
    const pick = await withClaimLock(() => pickAndClaim(ctx));
    if (!pick.job) {
      if (pick.queueEmpty) break;
      // Blocked: both worker slots busy, host groups busy/paused, a
      // legacy job running alone, or a cooldown. Wait briefly and
      // re-pick; if it stays blocked, return and let the client
      // re-kick the worker (it polls the queue continuously).
      if (++idleWaits > 30) break;
      await sleep(Math.min(Math.max(pick.waitMs, 250), 2000));
      continue;
    }
    idleWaits = 0;
    await runOneJob(ctx, pick.job, setsCache);
    processed++;
  }
  return { processed, busy: false };
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

export const Actions = {
  getCatalog: defineAction({
    description: "Returns the built-in provider catalog: HaGeZi levels via Control D, filtering providers, and unfiltered controls, with endpoints, facts, and scope badges.",
    request: z.object({}),
    response: z.object({ providers: z.array(providerSchema) }),
    async handler() {
      return {
        providers: CATALOG.map((p) => ({
          key: p.key,
          label: p.label,
          group: p.group,
          dohUrl: p.dohUrl,
          ips: p.ips,
          dot: p.dot,
          note: p.note,
          tier: p.tier ?? null,
          scope: p.scope,
          host_group: p.hostGroup,
        })),
      };
    },
  }),

  getSampleInfo: defineAction({
    description: "Returns the current test-domain sample sets: real valid domain counts for every category including NRD and overblocking, feed sizes, and sample dates. Builds samples on first call.",
    request: z.object({}),
    response: z.object({ samples: z.array(sampleInfoSchema), sample_set_id: z.string(), note: z.string().nullable() }),
    async handler(ctx) {
      const sets = await getSamples(ctx, false);
      const byCat = new Map(sets.map((s) => [s.category, s]));
      const samples = EXPECTED_CATEGORIES.map((cat) => {
        const s = byCat.get(cat);
        return {
          category: cat,
          valid_domains: s?.domains.length ?? 0,
          raw_count: s?.rawCount ?? 0,
          source_date: s?.sourceDate ?? "",
          fetched_at: s ? s.fetchedAt.toISOString() : "",
        };
      });
      return { samples, sample_set_id: sampleSetId(sets), note: null };
    },
  }),

  getSampleDomains: defineAction({
    description: "Returns the actual domains in the current sample snapshot (loaded through the same path as getSampleInfo), per category, each with its source-feed provenance tag — the read-only 'inspect domains' view behind the sample set viewer.",
    request: z.object({}),
    response: z.object({
      sample_set_id: z.string(),
      categories: z.array(
        z.object({
          category: z.string(),
          domains: z.array(z.object({ domain: z.string(), source: z.string().nullable() })),
        }),
      ),
    }),
    async handler(ctx) {
      const sets = await getSamples(ctx, false);
      const byCat = new Map(sets.map((s) => [s.category, s]));
      const categories = EXPECTED_CATEGORIES.map((cat) => {
        const s = byCat.get(cat);
        return {
          category: cat,
          domains: (s?.domains ?? []).map((d) => ({
            domain: d,
            source: s?.sources[d] ?? null,
          })),
        };
      });
      return { sample_set_id: sampleSetId(sets), categories };
    },
  }),

  refreshSamples: defineAction({
    description: "Re-fetches the live phishing/malware, C2, and newly-registered-domain feeds, re-samples them, and re-validates every domain against both unfiltered controls. Creates a NEW immutable sample snapshot and flips the current pointer. Rate-limited to one refresh per hour; health-checks both controls first and keeps the previous set if either is unreachable.",
    request: z.object({}),
    response: z.object({ samples: z.array(sampleInfoSchema), sample_set_id: z.string(), note: z.string().nullable() }),
    async handler(ctx) {
      // Light rate limit (audit fix #13): at most one refresh per hour —
      // extra calls return the existing set with a note instead of
      // hammering the upstream feeds.
      const last = await lastSampleRefreshAt(ctx);
      if (last > 0 && Date.now() - last < 3600 * 1000) {
        const sets = await getSamples(ctx, false);
        const byCat = new Map(sets.map((s) => [s.category, s]));
        const samples = EXPECTED_CATEGORIES.map((cat) => {
          const s = byCat.get(cat);
          return {
            category: cat,
            valid_domains: s?.domains.length ?? 0,
            raw_count: s?.rawCount ?? 0,
            source_date: s?.sourceDate ?? "",
            fetched_at: s ? s.fetchedAt.toISOString() : "",
          };
        });
        const mins = Math.max(1, Math.ceil((3600 * 1000 - (Date.now() - last)) / 60000));
        return {
          samples,
          sample_set_id: sampleSetId(sets),
          note: `Samples were refreshed less than an hour ago — showing the current set. Next refresh available in ~${mins} min.`,
        };
      }
      const sets = await getSamples(ctx, true);
      ctx.invalidateQueries();
      const byCat = new Map(sets.map((s) => [s.category, s]));
      const samples = EXPECTED_CATEGORIES.map((cat) => {
        const s = byCat.get(cat);
        return {
          category: cat,
          valid_domains: s?.domains.length ?? 0,
          raw_count: s?.rawCount ?? 0,
          source_date: s?.sourceDate ?? "",
          fetched_at: s ? s.fetchedAt.toISOString() : "",
        };
      });
      return { samples, sample_set_id: sampleSetId(sets), note: null };
    },
  }),

  validateProvider: defineAction({
    description: "Validates a custom DoH endpoint: requires https, rejects private/loopback/link-local/metadata addresses and internal hostnames (SSRF guard), and requires a real A record for example.com.",
    request: z.object({ dohUrl: z.string().trim().min(8).max(500) }),
    response: z.object({ ok: z.boolean(), message: z.string() }),
    privileged: [privileged.resolveHost, privileged.domainToAscii],
    async handler(ctx, args) {
      try {
        await assertSafeDohUrl(ctx, args.dohUrl);
      } catch (e) {
        return { ok: false, message: e instanceof Error ? e.message : String(e) };
      }
      try {
        const ans = await dohQuery(args.dohUrl, "example.com");
        if (hasRealA(ans)) {
          return { ok: true, message: `Endpoint answers — example.com resolved to ${ans.ips.join(", ")}.` };
        }
        return { ok: false, message: "Endpoint responded but returned no real A record for example.com." };
      } catch (e) {
        return { ok: false, message: `Endpoint did not answer a DNS query: ${e instanceof Error ? e.message : String(e)}` };
      }
    },
  }),

  runTest: defineAction({
    description: "Runs the full suite (latency, ads/trackers/malware/NRD blocking, overblocking, DNSSEC, CNAME-cloaking, AAAA spot-check) server-side against one provider and saves the run with its 0–100 composite score, using the fast runner configuration. Refuses to overlap a running or queued job (audit fix #2) — prefer enqueueTests.",
    privileged: [privileged.resolveHost, privileged.domainToAscii],
    request: z.object({
      providerKey: z.string().max(80).optional(),
      dohUrl: z.string().trim().max(500).optional(),
      label: z.string().trim().max(80).optional(),
      customDomains: z.array(z.string().trim().min(3).max(253)).max(50).optional(),
    }),
    response: z.object({ run: runSchema }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const active = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]))
        .limit(1);
      if (active.length > 0 || activeWorkers > 0) {
        throw new Error("A queued test is in progress — direct runs can't overlap the queue. Use enqueueTests so everything runs through the queue.");
      }
      const target = await resolveQueueTarget(ctx, args);
      const customDomains = args.customDomains ? await normalizeDomainList(ctx, args.customDomains) : undefined;
      const sets = await getSamples(ctx, false);
      const row = await executeRun(ctx, target, sets, customDomains, undefined, fastRunnerFor(target.hostGroup));
      ctx.invalidateQueries();
      return { run: runToApi(row) };
    },
  }),

  baselineAll: defineAction({
    description: "Re-baselines every catalog provider against one shared sample snapshot. Enqueues one baseline job per provider into the persistent queue (host groups interleaved, audit fix #9) instead of running 31 providers inside one HTTP request; watch progress via getQueueStatus. Providers that cannot be reached are recorded as failed jobs, never scored zero.",
    request: z.object({}),
    response: z.object({
      enqueued: z.number(),
      skipped_duplicates: z.number(),
      sample_set_id: z.string(),
    }),
    async handler(ctx) {
      const db = ctx.db<typeof schema>();
      const sets = await getSamples(ctx, false);
      const setId = sampleSetId(sets);
      const ordered = interleaveByHostGroup(CATALOG);
      let enqueued = 0;
      let skipped = 0;
      for (const def of ordered) {
        const existing = await db
          .select()
          .from(schema.testJobs)
          .where(
            and(
              eq(schema.testJobs.providerKey, def.key),
              eq(schema.testJobs.runnerConfigVersion, "fast"),
              inArray(schema.testJobs.status, ["queued", "running"]),
            ),
          )
          .limit(1);
        if (existing.length > 0) {
          skipped++;
          continue;
        }
        await db.insert(schema.testJobs).values({
          providerKey: def.key,
          label: def.label,
          dohUrl: def.dohUrl,
          isCustom: 0,
          kind: "baseline",
          status: "queued",
          sampleSetId: setId,
          customHash: "",
          runnerConfigVersion: "fast",
        });
        enqueued++;
      }
      ctx.invalidateQueries();
      // Honest accounting: these jobs are ENQUEUED, not completed —
      // completion is read from getQueueStatus as the worker drains them.
      return { enqueued, skipped_duplicates: skipped, sample_set_id: setId };
    },
  }),

  enqueueTests: defineAction({
    description: "Enqueues DNS test jobs (single providers, a run-all batch, or a baseline pass) into the persistent server-side queue. Jobs execute via processQueue — up to two workers concurrently, never two from the same host group; watch them live with getQueueStatus. Each job captures the current sample_set_id AND the 'fast' runner_config_version at enqueue time and dedupes on (provider, sample_set_id, custom-domains hash, runner config); the response reports which items were enqueued vs skipped as duplicates. Baseline batches are interleaved across host groups. Queue depth is capped.",
    privileged: [privileged.resolveHost, privileged.domainToAscii],
    request: z.object({
      items: z
        .array(
          z.object({
            providerKey: z.string().max(80).optional(),
            dohUrl: z.string().trim().max(500).optional(),
            label: z.string().trim().max(80).optional(),
          }),
        )
        .min(1)
        .max(40),
      kind: z.enum(["single", "baseline"]).default("single"),
      customDomains: z.array(z.string().trim().min(3).max(253)).max(50).optional(),
    }),
    response: z.object({
      job_ids: z.array(z.number()),
      enqueued: z.array(z.string()),
      skipped_duplicates: z.array(z.string()),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      // Validate + normalize custom domains up front (audit fix #7):
      // one invalid domain rejects the whole call with the reason.
      const customDomains = args.customDomains ? await normalizeDomainList(ctx, args.customDomains) : undefined;
      const customHash = customDomains && customDomains.length > 0 ? hashString([...customDomains].sort().join(",")) : "";
      // Queue depth cap (audit fix #13).
      const pending = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]));
      if (pending.length >= MAX_PENDING_JOBS) {
        throw new Error(`The test queue is full (${pending.length} jobs pending, cap ${MAX_PENDING_JOBS}). Let it drain before enqueueing more.`);
      }
      // Sample set pinned at ENQUEUE time (audit fix #3).
      const sets = await getSamples(ctx, false);
      const setId = sampleSetId(sets);
      // Resolve targets, then interleave host groups for baselines (#9).
      const resolved: Array<{ item: (typeof args.items)[number]; target: RunTarget }> = [];
      for (const item of args.items) {
        resolved.push({ item, target: await resolveQueueTarget(ctx, item) });
      }
      const ordered = args.kind === "baseline" ? interleaveByHostGroup(resolved, (r) => r.target.hostGroup) : resolved;
      const ids: number[] = [];
      const enqueued: string[] = [];
      const skipped: string[] = [];
      for (const { target } of ordered) {
        const providerKey = target.def?.key ?? `custom:${target.dohUrl}`;
        const existing = await db
          .select()
          .from(schema.testJobs)
          .where(
            and(
              eq(schema.testJobs.providerKey, providerKey),
              eq(schema.testJobs.sampleSetId, setId),
              eq(schema.testJobs.customHash, customHash),
              eq(schema.testJobs.runnerConfigVersion, "fast"),
              inArray(schema.testJobs.status, ["queued", "running"]),
            ),
          )
          .limit(1);
        const ex = existing[0];
        if (ex) {
          ids.push(ex.id);
          skipped.push(providerKey);
          continue;
        }
        const inserted = await db
          .insert(schema.testJobs)
          .values({
            providerKey,
            label: target.label,
            dohUrl: target.dohUrl,
            isCustom: target.isCustom,
            kind: args.kind,
            status: "queued",
            sampleSetId: setId,
            customHash,
            customDomainsJson: customDomains && customDomains.length > 0 ? JSON.stringify(customDomains) : null,
            // New enqueues always run under the fast config; the
            // version is pinned on the job so a later deploy can never
            // change the parameters mid-pass (Neon speedup item 7).
            runnerConfigVersion: "fast",
          })
          .returning({ id: schema.testJobs.id });
        const row = inserted[0];
        if (row) {
          ids.push(row.id);
          enqueued.push(providerKey);
        }
      }
      ctx.invalidateQueries();
      return { job_ids: ids, enqueued, skipped_duplicates: skipped };
    },
  }),

  processQueue: defineAction({
    description: "Queue worker: claims queued DNS test jobs and runs them, writing live progress (phase, queries done/total, heartbeat) to each job row, until the queue drains. Up to two workers run concurrently — never two jobs from the same host group, and legacy-config jobs always run alone under the legacy parameters. Claims are atomic and mutex-serialized; a running job with a heartbeat older than 90s is failed as stalled. Long-running by design — callers fire it (twice, for both worker slots) and poll getQueueStatus instead of awaiting the result.",
    privileged: [privileged.resolveHost, privileged.domainToAscii],
    request: z.object({}),
    response: z.object({ processed: z.number(), busy: z.boolean() }),
    async handler(ctx) {
      if (activeWorkers >= MAX_WORKERS) return { processed: 0, busy: true };
      activeWorkers++;
      try {
        return await drainQueue(ctx);
      } finally {
        activeWorkers--;
      }
    },
  }),

  getQueueStatus: defineAction({
    description: "Returns the test queue: every queued and running job in line order, plus the most recently finished jobs, with live phase/progress, failure reasons, and timestamps. Persisted server-side, so a page reload shows the true queue.",
    request: z.object({}),
    response: z.object({ jobs: z.array(jobSchema), queued: z.number(), running: z.number() }),
    async handler(ctx) {
      const db = ctx.db<typeof schema>();
      await reapStaleJobs(ctx);
      const active = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["queued", "running"]))
        .orderBy(asc(schema.testJobs.id));
      const recent = await db
        .select()
        .from(schema.testJobs)
        .where(inArray(schema.testJobs.status, ["complete", "failed", "cancelled"]))
        .orderBy(desc(schema.testJobs.id))
        .limit(10);
      return {
        jobs: [...active, ...recent].map(jobToApi),
        queued: active.filter((j) => j.status === "queued").length,
        running: active.filter((j) => j.status === "running").length,
      };
    },
  }),

  cancelJob: defineAction({
    description: "Cancels a test job that is still queued, removing it from the line. Running jobs cannot be cancelled — they finish or fail on their own.",
    request: z.object({ jobId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), message: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      // Atomic conditional update (audit fix #2): the status='queued'
      // guard is in the UPDATE itself, so a job that flipped to running
      // in the same instant is never cancelled mid-flight.
      const updated = await db
        .update(schema.testJobs)
        .set({ status: "cancelled", phase: "Cancelled", finishedAt: new Date() })
        .where(and(eq(schema.testJobs.id, args.jobId), eq(schema.testJobs.status, "queued")))
        .returning({ id: schema.testJobs.id });
      if (updated.length > 0) {
        ctx.invalidateQueries();
        return { ok: true, message: "Removed from the queue." };
      }
      const rows = await db.select().from(schema.testJobs).where(eq(schema.testJobs.id, args.jobId)).limit(1);
      const job = rows[0];
      if (!job) return { ok: false, message: "Job not found." };
      return {
        ok: false,
        message:
          job.status === "running"
            ? "Conflict: that job just started running — running jobs can't be cancelled; it will finish or fail on its own."
            : "That job is no longer queued.",
      };
    },
  }),

  listRuns: defineAction({
    description: "Lists saved test runs (including baselines) with composite scores, newest first.",
    request: z.object({ limit: z.number().int().positive().max(300).default(200) }),
    response: z.object({ runs: z.array(runSchema) }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      // Latest = most recently MEASURED (audit fix #10): imported
      // legacy runs carry their Dec 3 measurement time, so they can
      // never displace a newer run just because they were imported later.
      const rows = await db
        .select()
        .from(schema.testRuns)
        .orderBy(desc(schema.testRuns.createdAt), desc(schema.testRuns.id))
        .limit(args.limit);
      return { runs: rows.map(runToApi) };
    },
  }),

  getRunDetail: defineAction({
    description: "Returns the per-domain blocked/allowed detail for one saved run, including overblocking, DNSSEC, CNAME-cloaking, and AAAA sections when present.",
    request: z.object({ runId: z.number().int().positive() }),
    response: z.object({ detail: runDetailSchema.nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.testRuns).where(eq(schema.testRuns.id, args.runId)).limit(1);
      const row = rows[0];
      if (!row || !row.detailJson) return { detail: null };
      return { detail: normalizeDetail(JSON.parse(row.detailJson)) };
    },
  }),

  diffRuns: defineAction({
    description: "Per-domain diff between two saved runs: domains blocked by A but not B and vice versa, per category, plus whether the runs used different sample sets.",
    request: z.object({ runA: z.number().int().positive(), runB: z.number().int().positive() }),
    response: z.object({
      sample_mismatch: z.boolean(),
      sample_a: z.string(),
      sample_b: z.string(),
      categories: z.array(z.object({
        category: z.string(),
        only_a: z.array(z.string()),
        only_b: z.array(z.string()),
        both_blocked: z.number(),
        both_allowed: z.number(),
      })),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const load = async (id: number) => {
        const rows = await db.select().from(schema.testRuns).where(eq(schema.testRuns.id, id)).limit(1);
        const row = rows[0];
        if (!row) throw new Error(`Run ${id} not found`);
        return { row, detail: row.detailJson ? normalizeDetail(JSON.parse(row.detailJson)) : null };
      };
      const a = await load(args.runA);
      const b = await load(args.runB);
      const cats: Array<keyof RunDetail> = ["ads", "trackers", "malware", "nrd", "overblock1", "overblock2", "cname", "custom"];
      const categories = cats.map((cat) => {
        const aMap = new Map((a.detail?.[cat] ?? []).map((e) => [e.domain, e.status]));
        const bMap = new Map((b.detail?.[cat] ?? []).map((e) => [e.domain, e.status]));
        const onlyA: string[] = [];
        const onlyB: string[] = [];
        let bothBlocked = 0;
        let bothAllowed = 0;
        for (const [domain, status] of aMap) {
          const bs = bMap.get(domain);
          if (status === "blocked" && bs !== "blocked") onlyA.push(domain);
          if (status === "blocked" && bs === "blocked") bothBlocked++;
          if (status === "allowed" && bs === "allowed") bothAllowed++;
        }
        for (const [domain, status] of bMap) {
          if (status === "blocked" && aMap.get(domain) !== "blocked") onlyB.push(domain);
        }
        return { category: cat, only_a: onlyA, only_b: onlyB, both_blocked: bothBlocked, both_allowed: bothAllowed };
      });
      return {
        sample_mismatch: a.row.sampleSetId !== b.row.sampleSetId,
        sample_a: a.row.sampleSetId,
        sample_b: b.row.sampleSetId,
        categories,
      };
    },
  }),

  exportRuns: defineAction({
    description: "Exports all saved runs as JSON and CSV strings for download or analysis.",
    request: z.object({}),
    response: z.object({ json: z.string(), csv: z.string(), count: z.number() }),
    async handler(ctx) {
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.testRuns).orderBy(desc(schema.testRuns.id)).limit(300);
      const api = rows.map(runToApi);
      const header = "id,label,provider_key,score,band,scope,score_status,scoring_version,runner_config_version,throttle_retries,security,privacy,performance,latency_median_ms,latency_p95_ms,latency_connect_ms,latency_p90_ms,latency_warm_median_ms,latency_uncached_median_ms,latency_pop,latency_probe_failures,ads,trackers,malware,nrd,tier1_blocked,tier2_blocked,dnssec_pass,dnssec_level,error_rate,sample_set_id,created_at";
      const lines = api.map((r) => [
        r.id, r.label, r.provider_key, r.score ?? "", r.band ?? "", r.scope, r.score_status, r.scoring_version,
        r.runner_config_version, r.throttle_retries,
        r.security_score ?? "", r.privacy_score ?? "", r.performance_score ?? "",
        r.latency_median_ms ?? "", r.latency_p95_ms ?? "",
        r.latency_connect_ms ?? "", r.latency_p90_ms ?? "", r.latency_warm_median_ms ?? "", r.latency_uncached_median_ms ?? "",
        r.latency_pop ?? "", r.latency_probe_failures ?? "",
        `${r.ads_blocked}/${r.ads_tested}`, `${r.trackers_blocked}/${r.trackers_tested}`,
        `${r.malware_blocked}/${r.malware_tested}`, `${r.nrd_blocked}/${r.nrd_tested}`,
        r.tier1_blocked, r.tier2_blocked, r.dnssec_pass ?? "", r.dnssec_level ?? "", r.error_rate ?? "",
        r.sample_set_id, r.created_at,
      ].map(csvCell).join(","));
      return { json: JSON.stringify(api, null, 2), csv: [header, ...lines].join("\n"), count: api.length };
    },
  }),

  deleteRun: defineAction({
    description: "Deletes one saved test run from history.",
    request: z.object({ runId: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      const db = ctx.db<typeof schema>();
      await db.delete(schema.testRuns).where(eq(schema.testRuns.id, args.runId));
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  listCustomProviders: defineAction({
    description: "Lists the user's saved custom DoH providers.",
    request: z.object({}),
    response: z.object({
      providers: z.array(z.object({ id: z.number(), label: z.string(), doh_url: z.string() })),
    }),
    async handler(ctx) {
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.customProviders).orderBy(asc(schema.customProviders.label));
      return { providers: rows.map((r) => ({ id: r.id, label: r.label, doh_url: r.dohUrl })) };
    },
  }),

  saveCustomProvider: defineAction({
    description: "Saves a custom DoH provider (label + https URL) for repeated testing. The URL passes the SSRF guard (https only, no credentials, no private/loopback/link-local/metadata addresses or internal hostnames).",
    privileged: [privileged.resolveHost, privileged.domainToAscii],
    request: z.object({
      label: z.string().trim().min(1).max(80),
      dohUrl: z.string().trim().min(8).max(500),
    }),
    response: z.object({ id: z.number() }),
    async handler(ctx, args) {
      await assertSafeDohUrl(ctx, args.dohUrl);
      const db = ctx.db<typeof schema>();
      const inserted = await db
        .insert(schema.customProviders)
        .values({ label: args.label, dohUrl: args.dohUrl })
        .onConflictDoNothing({ target: schema.customProviders.dohUrl })
        .returning({ id: schema.customProviders.id });
      let id = inserted[0]?.id;
      if (id === undefined) {
        const existing = await db
          .select()
          .from(schema.customProviders)
          .where(eq(schema.customProviders.dohUrl, args.dohUrl))
          .limit(1);
        id = existing[0]?.id;
      }
      if (id === undefined) throw new Error("saveCustomProvider: no row");
      ctx.invalidateQueries();
      return { id };
    },
  }),

  deleteCustomProvider: defineAction({
    description: "Deletes one saved custom DoH provider.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      const db = ctx.db<typeof schema>();
      await db.delete(schema.customProviders).where(eq(schema.customProviders.id, args.id));
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  importBaseline: defineAction({
    description: "Imports the Dec 3, 2026 baseline measurements as saved runs, once. They are methodology-v1 rows: score_status 'legacy', scoring_version 1, no composite (small denominators, no latency/DNSSEC/overblock data). Idempotent — does nothing if baseline runs already exist (audit fix #10).",
    request: z.object({}),
    response: z.object({ imported: z.number() }),
    async handler(ctx) {
      const db = ctx.db<typeof schema>();
      const existing = await db
        .select()
        .from(schema.testRuns)
        .where(eq(schema.testRuns.isBaseline, 1))
        .limit(1);
      if (existing.length > 0) return { imported: 0 };
      const when = new Date("2026-12-03T20:00:00-05:00");
      let imported = 0;
      for (const b of BASELINE) {
        const def = CATALOG.find((p) => p.key === b.key);
        if (!def) continue;
        const scored = computeScore({
          isControl: CONTROL_KEYS.has(def.key),
          track: trackForScope(def.scope),
          malwareBlocked: b.malware[0], malwareTested: b.malware[1],
          adsBlocked: b.ads[0], adsTested: b.ads[1],
          trackersBlocked: b.trackers[0], trackersTested: b.trackers[1],
          nrdBlocked: b.nrd[0], nrdTested: b.nrd[1],
          tier1Blocked: 0, tier2Blocked: 0, overblockTested: 0,
          dnssecPoints: null,
          errorRate: 0,
        });
        await db.insert(schema.testRuns).values({
          providerKey: def.key,
          label: def.label,
          groupName: def.group,
          dohUrl: def.dohUrl,
          isCustom: 0,
          isBaseline: 1,
          latencyMedianMs: null,
          latencyMinMs: null,
          latencyP95Ms: null,
          adsBlocked: b.ads[0],
          adsTested: b.ads[1],
          trackersBlocked: b.trackers[0],
          trackersTested: b.trackers[1],
          malwareBlocked: b.malware[0],
          malwareTested: b.malware[1],
          nrdBlocked: b.nrd[0],
          nrdTested: b.nrd[1],
          score: scored.score,
          securityScore: scored.security,
          privacyScore: scored.privacy,
          performanceScore: scored.performance,
          band: scored.band,
          scope: def.scope,
          scoreStatus: "legacy",
          scoringVersion: 1,
          sampleDate: BASELINE_DATE,
          sampleSetId: "baseline-2026-12-03",
          detailJson: null,
          status: "complete",
          error: null,
          createdAt: when,
        });
        imported++;
      }
      ctx.invalidateQueries();
      return { imported };
    },
  }),
} satisfies ActionsModule;
