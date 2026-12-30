export interface ProviderDef {
  key: string;
  label: string;
  group: "privacy" | "threats" | "unfiltered";
  dohUrl: string;
  /** Plain-DNS IPv4 pair as published by the provider (primary, secondary), or null for DoH/DoT-only resolvers. */
  primaryIp: string | null;
  secondaryIp: string | null;
  /** Plain-DNS IPv6 pair as published by the provider (primary, secondary), or null when unpublished. */
  primaryIpv6: string | null;
  secondaryIpv6: string | null;
  dot: string;
  note: string;
  tier?: string;
  scope: string;
  /** Upstream infrastructure owner — baseline passes interleave host
   *  groups so one operator (most endpoints are Control D-hosted)
   *  is never hammered back-to-back from one IP. */
  hostGroup: string;
  /** False when the operator publishes no plain TCP/UDP port-53 service (DoH/DoT only). */
  supportsPlainDns?: boolean;
}

// Display order = array order within each group: Privacy & Ad Blocking
// (HaGeZi tiers first, then Control D's other hosted community lists, then
// the filtering services), Threat Blocking Only, Unfiltered (No Blocking).
export const CATALOG: ProviderDef[] = [
  { key: "hagezi-light", label: "HaGeZi Light", group: "privacy", scope: "Ads & Trackers", tier: "~81k entries — minimal, lowest breakage", dohUrl: "https://freedns.controld.com/x-hagezi-light", primaryIp: "76.76.2.37", secondaryIp: "76.76.10.37", primaryIpv6: "2606:1a40::37", secondaryIpv6: "2606:1a40:1::37", dot: "x-hagezi-light.freedns.controld.com", note: "HaGeZi Multi Light via Control D. Ads, trackers, annoyances at the gentlest level.", hostGroup: "controld" },
  { key: "hagezi-normal", label: "HaGeZi Normal", group: "privacy", scope: "Ads & Trackers", tier: "~178k entries", dohUrl: "https://freedns.controld.com/x-hagezi-normal", primaryIp: "76.76.2.40", secondaryIp: "76.76.10.40", primaryIpv6: "2606:1a40::40", secondaryIpv6: "2606:1a40:1::40", dot: "x-hagezi-normal.freedns.controld.com", note: "HaGeZi Multi Normal via Control D.", hostGroup: "controld" },
  { key: "hagezi-pro", label: "HaGeZi Pro", group: "privacy", scope: "Ads & Trackers", tier: "~224k entries — HaGeZi's recommended default", dohUrl: "https://freedns.controld.com/x-hagezi-pro", primaryIp: "76.76.2.41", secondaryIp: "76.76.10.41", primaryIpv6: "2606:1a40::41", secondaryIpv6: "2606:1a40:1::41", dot: "x-hagezi-pro.freedns.controld.com", note: "HaGeZi Multi Pro via Control D. The tier HaGeZi recommends for most setups.", hostGroup: "controld" },
  { key: "hagezi-proplus", label: "HaGeZi Pro++", group: "privacy", scope: "Ads & Trackers", tier: "~240k entries", dohUrl: "https://freedns.controld.com/x-hagezi-proplus", primaryIp: "76.76.2.42", secondaryIp: "76.76.10.42", primaryIpv6: "2606:1a40::42", secondaryIpv6: "2606:1a40:1::42", dot: "x-hagezi-proplus.freedns.controld.com", note: "HaGeZi Multi Pro++ via Control D. Pro plus extra tracker/telemetry lists.", hostGroup: "controld" },
  { key: "hagezi-ultimate", label: "HaGeZi Ultimate", group: "privacy", scope: "Ads & Trackers", tier: "~269k entries — highest breakage risk", dohUrl: "https://freedns.controld.com/x-hagezi-ultimate", primaryIp: "76.76.2.45", secondaryIp: "76.76.10.45", primaryIpv6: "2606:1a40::45", secondaryIpv6: "2606:1a40:1::45", dot: "x-hagezi-ultimate.freedns.controld.com", note: "HaGeZi Multi Ultimate via Control D. Everything, including aggressive lists; expect some false positives.", hostGroup: "controld" },
  { key: "x-oisd", label: "OISD — Full (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-oisd", primaryIp: "76.76.2.32", secondaryIp: "76.76.10.32", primaryIpv6: "2606:1a40::32", secondaryIpv6: "2606:1a40:1::32", dot: "x-oisd.freedns.controld.com", note: "OISD Full community blocklist hosted by Control D: ads, malware, phishing, tracking; prioritizes functionality over blocking.", hostGroup: "controld" },
  { key: "x-oisd-basic", label: "OISD — Basic (via Control D)", group: "privacy", scope: "Ads & Trackers", dohUrl: "https://freedns.controld.com/x-oisd-basic", primaryIp: "76.76.2.33", secondaryIp: "76.76.10.33", primaryIpv6: "2606:1a40::33", secondaryIpv6: "2606:1a40:1::33", dot: "x-oisd-basic.freedns.controld.com", note: "OISD Basic community blocklist hosted by Control D: smaller variant focusing on ads and mobile app ads.", hostGroup: "controld" },
  { key: "x-stevenblack", label: "StevenBlack Unified (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-stevenblack", primaryIp: "76.76.2.35", secondaryIp: "76.76.10.35", primaryIpv6: "2606:1a40::35", secondaryIpv6: "2606:1a40:1::35", dot: "x-stevenblack.freedns.controld.com", note: "StevenBlack unified hosts community blocklist hosted by Control D: curated sources blocking adware and malware.", hostGroup: "controld" },
  { key: "x-1hosts-lite", label: "1Hosts — Lite (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-1hosts-lite", primaryIp: "76.76.2.38", secondaryIp: "76.76.10.38", primaryIpv6: "2606:1a40::38", secondaryIpv6: "2606:1a40:1::38", dot: "x-1hosts-lite.freedns.controld.com", note: "1Hosts Lite community blocklist hosted by Control D: ads, trackers, and malware, prioritizing functionality.", hostGroup: "controld" },
  { key: "x-1hosts-pro", label: "1Hosts — Pro (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-1hosts-pro", primaryIp: "76.76.2.39", secondaryIp: "76.76.10.39", primaryIpv6: "2606:1a40::39", secondaryIpv6: "2606:1a40:1::39", dot: "x-1hosts-pro.freedns.controld.com", note: "1Hosts Pro community blocklist hosted by Control D (official slug/IPs). Note: as of Dec 26, 2026, this upstream mirror fails open and blocks 0 test domains.", hostGroup: "controld" },
  { key: "x-1hosts-xtra", label: "1Hosts — Xtra (via Control D)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/x-1hosts-xtra", primaryIp: "76.76.2.48", secondaryIp: "76.76.10.48", primaryIpv6: "2606:1a40::48", secondaryIpv6: "2606:1a40:1::48", dot: "x-1hosts-xtra.freedns.controld.com", note: "1Hosts Xtra community blocklist hosted by Control D: ads, trackers, and malware, prioritizing privacy.", hostGroup: "controld" },
  { key: "adguard", label: "AdGuard Default", group: "privacy", scope: "All-in-One", dohUrl: "https://dns.adguard-dns.com/dns-query", primaryIp: "94.140.14.14", secondaryIp: "94.140.15.15", primaryIpv6: "2a10:50c0::ad1:ff", secondaryIpv6: "2a10:50c0::ad2:ff", dot: "dns.adguard-dns.com", note: "AdGuard DNS Default: blocks ads, trackers, and phishing/malware directly on AdGuard's servers. Cyprus; no account required.", hostGroup: "adguard" },
  { key: "controld-p2", label: "Control D — Ads & Tracking (p2)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/p2", primaryIp: "76.76.2.2", secondaryIp: "76.76.10.2", primaryIpv6: "2606:1a40::2", secondaryIpv6: "2606:1a40:1::2", dot: "p2.freedns.controld.com", note: "Free preset: malware + ads + trackers.", hostGroup: "controld" },
  { key: "controld-p3", label: "Control D — Ads, Tracking & Social (p3)", group: "privacy", scope: "All-in-One", dohUrl: "https://freedns.controld.com/p3", primaryIp: "76.76.2.3", secondaryIp: "76.76.10.3", primaryIpv6: "2606:1a40::3", secondaryIpv6: "2606:1a40:1::3", dot: "p3.freedns.controld.com", note: "Free preset: p2 plus social-network blocking.", hostGroup: "controld" },
  { key: "adguard-family", label: "AdGuard Family", group: "privacy", scope: "Family", dohUrl: "https://family.adguard-dns.com/dns-query", primaryIp: "94.140.14.15", secondaryIp: "94.140.15.16", primaryIpv6: "2a10:50c0::bad1:ff", secondaryIpv6: "2a10:50c0::bad2:ff", dot: "family.adguard-dns.com", note: "AdGuard DNS Family Protection: blocks ads, trackers, phishing, and adult content, and enforces safe search. Cyprus; no account required.", hostGroup: "adguard" },
  { key: "controld-family", label: "Control D — Family", group: "privacy", scope: "Family", dohUrl: "https://freedns.controld.com/family", primaryIp: "76.76.2.4", secondaryIp: "76.76.10.4", primaryIpv6: "2606:1a40::4", secondaryIpv6: "2606:1a40:1::4", dot: "family.freedns.controld.com", note: "Free preset: p3 plus adult content, gambling and dating.", hostGroup: "controld" },
  { key: "cloudflare-family", label: "Cloudflare Family (1.1.1.3)", group: "privacy", scope: "Family", dohUrl: "https://family.cloudflare-dns.com/dns-query", primaryIp: "1.1.1.3", secondaryIp: "1.0.0.3", primaryIpv6: "2606:4700:4700::1113", secondaryIpv6: "2606:4700:4700::1003", dot: "family.cloudflare-dns.com", note: "Security filtering plus adult-content blocking.", hostGroup: "cloudflare" },
  { key: "cleanbrowsing-family", label: "CleanBrowsing Family", group: "privacy", scope: "Family", dohUrl: "https://doh.cleanbrowsing.org/doh/family-filter/", primaryIp: "185.228.168.168", secondaryIp: "185.228.169.168", primaryIpv6: "2a0d:2a00:1::", secondaryIpv6: "2a0d:2a00:2::", dot: "family-filter-dns.cleanbrowsing.org", note: "Security filtering plus adult content, mixed content and safe search enforcement.", hostGroup: "cleanbrowsing" },
  { key: "cleanbrowsing-adult", label: "CleanBrowsing Adult Filter", group: "privacy", scope: "Family", dohUrl: "https://doh.cleanbrowsing.org/doh/adult-filter/", primaryIp: "185.228.168.10", secondaryIp: "185.228.169.11", primaryIpv6: "2a0d:2a00:1::1", secondaryIpv6: "2a0d:2a00:2::1", dot: "adult-filter-dns.cleanbrowsing.org", note: "Blocks adult and explicit domains while leaving mixed sites (e.g. Reddit) and VPNs open.", hostGroup: "cleanbrowsing" },
  { key: "opendns-familyshield", label: "OpenDNS FamilyShield", group: "privacy", scope: "Family", dohUrl: "https://doh.familyshield.opendns.com/dns-query", primaryIp: "208.67.222.123", secondaryIp: "208.67.220.123", primaryIpv6: "2620:119:35::123", secondaryIpv6: "2620:119:53::123", dot: "dns.familyshield.opendns.com", note: "OpenDNS with adult-content categories pre-blocked, no account needed.", hostGroup: "opendns" },
  { key: "cira-family", label: "CIRA Canadian Shield Family", group: "privacy", scope: "Family", dohUrl: "https://family.canadianshield.cira.ca/dns-query", primaryIp: "149.112.121.30", secondaryIp: "149.112.122.30", primaryIpv6: "2620:10a:80bb::30", secondaryIpv6: "2620:10a:80bc::30", dot: "family.canadianshield.cira.ca", note: "Canadian non-profit (CIRA): malware/phishing plus adult-content blocking.", hostGroup: "cira" },
  { key: "dns4eu-child", label: "DNS4EU Child Protection", group: "privacy", scope: "Family", dohUrl: "https://child.joindns4.eu/dns-query", primaryIp: "86.54.11.12", secondaryIp: "86.54.11.212", primaryIpv6: "2a13:1001::86:54:11:12", secondaryIpv6: "2a13:1001::86:54:11:212", dot: "child.joindns4.eu", note: "EU-funded resolver (Whalebone). Protective plus child-safety/adult-content filtering; blocked pages land on 51.15.69.11.", hostGroup: "dns4eu" },
  { key: "dns4eu-noads", label: "DNS4EU Protective + AdBlock", group: "privacy", scope: "All-in-One", dohUrl: "https://noads.joindns4.eu/dns-query", primaryIp: "86.54.11.13", secondaryIp: "86.54.11.213", primaryIpv6: "2a13:1001::86:54:11:13", secondaryIpv6: "2a13:1001::86:54:11:213", dot: "noads.joindns4.eu", note: "EU-funded resolver (Whalebone). Protective + ad-blocking variant: malware/phishing and ads; EU jurisdiction, no-logs policy.", hostGroup: "dns4eu" },
  { key: "rethinkdns", label: "RethinkDNS (Full + Extra Security + Extreme Privacy)", group: "privacy", scope: "All-in-One", dohUrl: "https://max.rethinkdns.com/1:-B9_Av__8J8NQMBvCNSogxAACmoAUA==", primaryIp: null, secondaryIp: null, primaryIpv6: null, secondaryIpv6: null, dot: "max.rethinkdns.com", note: "Open-source DoH/DoT resolver on Fly.io (max.rethinkdns.com) with Full + Extra Security + Extreme Privacy blocklist stamp. No plain-DNS IP pair is published; max.rethinkdns.com applies custom stamps (unlike sky.rethinkdns.com) but does not validate DNSSEC.", hostGroup: "rethinkdns" },
  { key: "libredns-noads", label: "LibreDNS NoAds", group: "privacy", scope: "Ads & Trackers", dohUrl: "https://doh.libredns.gr/noads", primaryIp: "116.202.176.26", secondaryIp: null, primaryIpv6: "2a01:4f8:1c0c:8274::1", secondaryIpv6: null, dot: "noads.libredns.gr", note: "LibreOps (Germany/Hetzner) ad- and tracker-blocking endpoint. Single server; encrypted-only (DoH/DoT, no plain port-53) and does not validate DNSSEC.", hostGroup: "libredns", supportsPlainDns: false },
  { key: "ano-band", label: "ano.band", group: "privacy", scope: "Ads & Trackers", dohUrl: "https://dns.ano.band/dns-query", primaryIp: "194.62.248.115", secondaryIp: null, primaryIpv6: "2a0e:97c0:3ea:848::1", secondaryIpv6: null, dot: "dns.ano.band", note: "Independent single-server resolver (Frankfurt, Datalix; no redundancy). Encrypted-only (DoH/DoT, no plain port-53), DNSSEC-validating, blocks ads/trackers with HaGeZi Multi Pro (NXDOMAIN). No query logging; 50 qps/IP limit.", hostGroup: "ano-band", supportsPlainDns: false },
  { key: "hagezi-tif", label: "HaGeZi TIF", group: "threats", scope: "Security-Only", tier: "~1M entries — threats only", dohUrl: "https://freedns.controld.com/x-hagezi-tif", primaryIp: "76.76.2.46", secondaryIp: "76.76.10.46", primaryIpv6: "2606:1a40::46", secondaryIpv6: "2606:1a40:1::46", dot: "x-hagezi-tif.freedns.controld.com", note: "HaGeZi Threat Intelligence Feeds via Control D: malware, phishing, NRD, DGA, fake shops. Meant to run alongside a Multi tier, not instead of one.", hostGroup: "controld" },
  { key: "cloudflare-security", label: "Cloudflare Security (1.1.1.2)", group: "threats", scope: "Security-Only", dohUrl: "https://security.cloudflare-dns.com/dns-query", primaryIp: "1.1.1.2", secondaryIp: "1.0.0.2", primaryIpv6: "2606:4700:4700::1112", secondaryIpv6: "2606:4700:4700::1002", dot: "security.cloudflare-dns.com", note: "Malware/phishing filtering only; no ad or tracker blocking.", hostGroup: "cloudflare" },
  { key: "quad9", label: "Quad9", group: "threats", scope: "Security-Only", dohUrl: "https://dns.quad9.net/dns-query", primaryIp: "9.9.9.9", secondaryIp: "149.112.112.112", primaryIpv6: "2620:fe::fe", secondaryIpv6: "2620:fe::9", dot: "dns.quad9.net", note: "Swiss non-profit; 20+ threat feeds, no IP logging. Malware/phishing only — never ads.", hostGroup: "quad9" },
  { key: "cleanbrowsing-security", label: "CleanBrowsing Security", group: "threats", scope: "Security-Only", dohUrl: "https://doh.cleanbrowsing.org/doh/security-filter/", primaryIp: "185.228.168.9", secondaryIp: "185.228.169.9", primaryIpv6: "2a0d:2a00:1::2", secondaryIpv6: "2a0d:2a00:2::2", dot: "security-filter-dns.cleanbrowsing.org", note: "Malware/phishing filtering only.", hostGroup: "cleanbrowsing" },
  { key: "controld-p1", label: "Control D — Malware (p1)", group: "threats", scope: "Security-Only", dohUrl: "https://freedns.controld.com/p1", primaryIp: "76.76.2.1", secondaryIp: "76.76.10.1", primaryIpv6: "2606:1a40::1", secondaryIpv6: "2606:1a40:1::1", dot: "p1.freedns.controld.com", note: "Free preset: malware/phishing only, plus Control D's IP-based blocking of malicious ranges. Canada (Windscribe).", hostGroup: "controld" },
  { key: "opendns", label: "OpenDNS", group: "threats", scope: "Security-Only", dohUrl: "https://doh.opendns.com/dns-query", primaryIp: "208.67.222.222", secondaryIp: "208.67.220.220", primaryIpv6: "2620:119:35::35", secondaryIpv6: "2620:119:53::53", dot: "dns.opendns.com", note: "Cisco. Phishing protection by default; category filtering needs an account. Blocked queries land on its guide pages (146.112.61.0/24).", hostGroup: "opendns" },
  { key: "cira-protected", label: "CIRA Canadian Shield Protected", group: "threats", scope: "Security-Only", dohUrl: "https://protected.canadianshield.cira.ca/dns-query", primaryIp: "149.112.121.20", secondaryIp: "149.112.122.20", primaryIpv6: "2620:10a:80bb::20", secondaryIpv6: "2620:10a:80bc::20", dot: "protected.canadianshield.cira.ca", note: "Canadian non-profit (CIRA): malware and phishing filtering only.", hostGroup: "cira" },
  { key: "dns4eu", label: "DNS4EU Protective", group: "threats", scope: "Security-Only", dohUrl: "https://protective.joindns4.eu/dns-query", primaryIp: "86.54.11.1", secondaryIp: "86.54.11.201", primaryIpv6: "2a13:1001::86:54:11:1", secondaryIpv6: "2a13:1001::86:54:11:201", dot: "protective.joindns4.eu", note: "EU-funded resolver (Whalebone). Protective variant blocks malware/phishing only; blocked pages land on 51.15.69.11.", hostGroup: "dns4eu" },
  { key: "cloudflare", label: "Cloudflare (unfiltered)", group: "unfiltered", scope: "Control", dohUrl: "https://cloudflare-dns.com/dns-query", primaryIp: "1.1.1.1", secondaryIp: "1.0.0.1", primaryIpv6: "2606:4700:4700::1111", secondaryIpv6: "2606:4700:4700::1001", dot: "cloudflare-dns.com", note: "Control resolver — no filtering. US company; query logs deleted within 24h per its privacy policy.", hostGroup: "cloudflare" },
  { key: "google", label: "Google Public DNS", group: "unfiltered", scope: "Control", dohUrl: "https://dns.google/dns-query", primaryIp: "8.8.8.8", secondaryIp: "8.8.4.4", primaryIpv6: "2001:4860:4860::8888", secondaryIpv6: "2001:4860:4860::8844", dot: "dns.google", note: "Control resolver — no filtering. US; temporary logs ~24–48h, permanent logs anonymized per Google.", hostGroup: "google" },
  { key: "quad9-unfiltered", label: "Quad9 Unfiltered", group: "unfiltered", scope: "Control", dohUrl: "https://dns10.quad9.net/dns-query", primaryIp: "9.9.9.10", secondaryIp: "149.112.112.10", primaryIpv6: "2620:fe::10", secondaryIpv6: "2620:fe::fe:10", dot: "dns10.quad9.net", note: "Quad9 with no threat filtering (still DNSSEC-validating; Swiss non-profit, no IP logging).", hostGroup: "quad9" },
  { key: "nextdns-unfiltered", label: "NextDNS (unfiltered)", group: "unfiltered", scope: "Control", dohUrl: "https://dns.nextdns.io/dns-query", primaryIp: "45.90.28.0", secondaryIp: "45.90.30.0", primaryIpv6: "2a07:a8c0::", secondaryIpv6: "2a07:a8c1::", dot: "dns.nextdns.io", note: "Unconfigured public NextDNS anycast endpoint (no profile ID): unfiltered, DNSSEC-validating, no free-tier query cap.", hostGroup: "nextdns" },
  { key: "adguard-unfiltered", label: "AdGuard Unfiltered", group: "unfiltered", scope: "Control", dohUrl: "https://unfiltered.adguard-dns.com/dns-query", primaryIp: "94.140.14.140", secondaryIp: "94.140.14.141", primaryIpv6: "2a10:50c0::1:ff", secondaryIpv6: "2a10:50c0::2:ff", dot: "unfiltered.adguard-dns.com", note: "AdGuard DNS Non-filtering server — no blocking or safe search. Cyprus.", hostGroup: "adguard" },
  { key: "controld-p0", label: "Control D — Unfiltered (p0)", group: "unfiltered", scope: "Control", dohUrl: "https://freedns.controld.com/p0", primaryIp: "76.76.2.0", secondaryIp: "76.76.10.0", primaryIpv6: "2606:1a40::0", secondaryIpv6: "2606:1a40:1::0", dot: "p0.freedns.controld.com", note: "Free preset: no filtering at all — Control D as a plain resolver. Canada (Windscribe).", hostGroup: "controld" },
  { key: "controld-uncensored", label: "Control D — Uncensored", group: "unfiltered", scope: "Control", dohUrl: "https://freedns.controld.com/uncensored", primaryIp: "76.76.2.5", secondaryIp: "76.76.10.5", primaryIpv6: "2606:1a40::5", secondaryIpv6: "2606:1a40:1::5", dot: "uncensored.freedns.controld.com", note: "Free 'Advanced' preset: blocks nothing; unblocks domains censored in various countries. Canada (Windscribe).", hostGroup: "controld" },
  { key: "cira-private", label: "CIRA Canadian Shield Private", group: "unfiltered", scope: "Control", dohUrl: "https://private.canadianshield.cira.ca/dns-query", primaryIp: "149.112.121.10", secondaryIp: "149.112.122.10", primaryIpv6: "2620:10a:80bb::10", secondaryIpv6: "2620:10a:80bc::10", dot: "private.canadianshield.cira.ca", note: "Canadian non-profit (CIRA): unfiltered DNS resolution only.", hostGroup: "cira" },
  { key: "dns4eu-unfiltered", label: "DNS4EU Unfiltered", group: "unfiltered", scope: "Control", dohUrl: "https://unfiltered.joindns4.eu/dns-query", primaryIp: "86.54.11.100", secondaryIp: "86.54.11.200", primaryIpv6: "2a13:1001::86:54:11:100", secondaryIpv6: "2a13:1001::86:54:11:200", dot: "unfiltered.joindns4.eu", note: "EU-funded resolver (Whalebone). Unfiltered variant under EU jurisdiction.", hostGroup: "dns4eu" },
  { key: "dns-sb", label: "DNS.SB", group: "unfiltered", scope: "Control", dohUrl: "https://doh.dns.sb/dns-query", primaryIp: "185.222.222.222", secondaryIp: "45.11.45.11", primaryIpv6: "2a09::", secondaryIpv6: "2a11::", dot: "dot.sb", note: "Privacy-first no-log global anycast resolver (xTom GmbH). DNSSEC-validating, unfiltered.", hostGroup: "dnssb" },
  { key: "digitale-gesellschaft", label: "Digitale Gesellschaft", group: "unfiltered", scope: "Control", dohUrl: "https://dns.digitale-gesellschaft.ch/dns-query", primaryIp: "185.95.218.42", secondaryIp: "185.95.218.43", primaryIpv6: "2a05:fc84::42", secondaryIpv6: "2a05:fc84::43", dot: "dns.digitale-gesellschaft.ch", note: "Swiss non-profit civil-society resolver: encrypted-only, no logs, DNSSEC-validating, unfiltered.", hostGroup: "digitale-gesellschaft", supportsPlainDns: false },
  { key: "libredns", label: "LibreDNS (unfiltered)", group: "unfiltered", scope: "Control", dohUrl: "https://doh.libredns.gr/dns-query", primaryIp: "116.202.176.26", secondaryIp: null, primaryIpv6: "2a01:4f8:1c0c:8274::1", secondaryIpv6: null, dot: "dot.libredns.gr", note: "LibreOps (Germany/Hetzner) unfiltered resolver. Single server; encrypted-only (DoH/DoT, no plain port-53) and does not validate DNSSEC.", hostGroup: "libredns", supportsPlainDns: false },
];

export function scopeForKey(key: string | undefined, isCustom: boolean): string {
  if (isCustom) return "All-in-One";
  const def = key ? CATALOG.find((p) => p.key === key) : undefined;
  return def?.scope ?? "All-in-One";
}

function dedupe(list: string[]): string[] {
  return [...new Set(list.map((d) => d.trim().toLowerCase()))];
}

export const ADS_DOMAINS: string[] = dedupe([
  "ad.doubleclick.net", "pagead2.googlesyndication.com", "ads.pubmatic.com", "trc.taboola.com",
  "ads.outbrain.com", "securepubads.g.doubleclick.net", "ads.amazon.com", "adservice.google.com",
  "ads.yahoo.com", "ads.reddit.com", "ads.tiktok.com", "ads.pinterest.com", "adnxs.com", "adsrvr.org",
  "ads.criteo.com", "static.criteo.net", "ads.rubiconproject.com", "ib.adnxs.com", "secure.adnxs.com",
  "s.moatads.com", "adsafeprotected.com", "a.adsafeprotected.com", "cdn.adsafeprotected.com",
  "ads.amazon-adsystem.com", "amazon-adsystem.com", "ads.smartadserver.com", "www.smartadserver.com",
  "ads.adform.com", "adx.adform.net", "ads.yieldmo.com", "ads.sharethrough.com", "ads.gumgum.com",
  "ads.triplelift.com", "as.casalemedia.com", "ads.contextweb.com", "ads.sovrn.com", "ads.33across.com",
  "ads.bidswitch.net", "ads.asymptotic.com", "ads.indexww.com", "ads.openx.net", "ads.lijit.com",
  "ads.magnite.com", "ads.themoneytizer.com", "ads.viralize.com", "ads.aerserv.com",
  "ads.inmobi.com", "ads.startappservice.com", "ads.mopub.com", "ads.flurry.com", "ads.vungle.com",
  "www.googleadservices.com", "tpc.googlesyndication.com", "adclick.g.doubleclick.net",
  "ads.bing.com", "ads.linkedin.com", "ad.atdmt.com", "ads.atdmt.com", "bs.serving-sys.com",
  "ads.media.net", "ads.primis.tech", "ads.stickyadstv.com", "ads.undertone.com", "ads.zedo.com",
  "ads.adaptv.advertising.com", "adserver.adtech.de", "ads.adfox.ru",
  "pagead2.googleadservices.com", "partner.googleadservices.com", "www.googletagservices.com",
  "ads.google.com", "cm.g.doubleclick.net", "pubads.g.doubleclick.net",
  "securepubads.g.doubleclick.com", "ads.us.criteo.com", "dis.criteo.com", "static.criteo.com",
  "gum.criteo.com", "ads.openx.com", "ox-d.openx.net", "image6.pubmatic.com",
  "hbopenbid.pubmatic.com", "fastlane.rubiconproject.com", "pixel.rubiconproject.com",
  "udc.yahoo.com", "adtech.yahooinc.com", "aax.amazon-adsystem.com", "s.amazon-adsystem.com",
  "fls-na.amazon-adsystem.com", "ads-api.twitter.com", "ads-api.tiktok.com", "ads-sg.tiktok.com",
  "ads.facebook.com", "ads.instagram.com", "ads.snapchat.com", "tr6.snapchat.com",
  "ads.spotify.com", "ads.twitch.tv", "ads.hulu.com", "ads.netflix.com", "ads.paramount.com",
  "ads.nbcuni.com", "ads.fox.com", "ads.cnn.com", "ads.nytimes.com", "ads.washingtonpost.com",
  "ads.theguardian.com", "ads.bbc.com", "ads.reuters.com", "ads.bloomberg.com", "ads.wsj.com",
  "ads.forbes.com", "ads.businessinsider.com", "ads.buzzfeed.com", "ads.vice.com",
  "ads.voxmedia.com", "ads.meredith.com", "ads.hearst.com", "ads.conde.com", "ads.ziffdavis.com",
  "ads.futureplc.com", "ads.valnetinc.com", "ads.taboola.com", "cdn.taboola.com", "api.taboola.com",
  "widgets.outbrain.com", "odb.outbrain.com", "log.outbrainimg.com", "btloader.com",
  "ap.lijit.com", "ads.indexexchange.com", "ww1097.smartadserver.com", "s1.adform.net",
  "ads.springserve.com", "ads.xandr.com", "ads.appnexus.com",
]);

export const TRACKER_DOMAINS: string[] = dedupe([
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
  "www.googletagmanager.com", "ssl.google-analytics.com", "analytics.google.com", "gtag.google.com",
  "graph.facebook.com", "an.facebook.com", "snap.licdn.com", "analytics-sg.tiktok.com",
  "clarity.ms", "rs.fullstory.com", "static.hotjar.com", "insights.hotjar.com",
  "cdn.logrocket.com", "cdn.lr-ingest.io", "scorecardresearch.com", "cdn.mxpnl.com",
  "mc.yandex.com", "cdn.matomo.cloud", "js.hsforms.net", "api.hubapi.com", "tags-eu.tiqcdn.com",
  "cdn.optimizely.com", "logx.optimizely.com", "cdn.branch.io", "api2.branch.io", "cdn.attn.tv",
  "events.attn.tv", "cdn.shopify.com", "monorail-edge.shopifysvc.com", "cdn.paddle.com",
  "checkout.paddle.com", "js.stripe.com", "m.stripe.network", "cdn.pendo.io", "app.pendo.io",
  "cdn.intercom.io", "widget.intercom.io", "api-iam.intercom.io", "cdn.zendesk.com",
  "static.zdassets.com", "cdn.drift.com", "js.driftt.com", "cdn.crisp.chat", "client.crisp.chat",
  "cdn.livechatinc.com", "api.livechatinc.com", "cdn.tawk.to", "embed.tawk.to", "cdn.userlike.com",
  "cdn.freshworks.com", "cdn.olark.com", "cdn.sentry.io", "browser.sentry-cdn.com",
  "cdn.rollbar.com", "cdn.trackjs.com", "cdn.airbrake.io", "cdn.raygun.io", "cdn.honeybadger.io",
  "cdn.datadoghq.com", "browser-intake-datadoghq.com", "cdn.splunk.com", "cdn.loggly.com",
  "cdn.papertrail.com",
]);

export const OVERBLOCK_TIER1: string[] = [
  "github.com", "apple.com", "icloud.com", "login.microsoftonline.com", "accounts.google.com",
  "stripe.com", "paypal.com", "amazon.com", "netflix.com", "spotify.com", "zoom.us", "slack.com",
  "dropbox.com", "en.wikipedia.org", "openai.com", "whatsapp.com", "chase.com", "wellsfargo.com",
  "cdn.jsdelivr.net", "registry.npmjs.org", "pypi.org", "login.live.com", "id.apple.com",
  "outlook.office365.com", "teams.microsoft.com",
];

export const OVERBLOCK_TIER2: string[] = [
  "s.youtube.com", "t.co", "bit.ly", "lnkd.in", "ow.ly", "buff.ly", "dl.google.com",
  "update.googleapis.com", "play.googleapis.com", "apps.apple.com", "support.apple.com",
  "answers.microsoft.com", "help.netflix.com", "community.spotify.com", "status.slack.com",
  "a.co", "amzn.to", "youtu.be", "fb.watch", "ig.me", "wa.me", "ocsp.digicert.com",
  "crl.sectigo.com", "ocsp.int-x3.letsencrypt.org", "sentry.io",
];

export const CNAME_CANDIDATES: string[] = dedupe([
  "metrics.fidelity.com", "metrics.starbucks.com", "analytics.cvs.com", "metrics.walmart.com",
  "analytics.target.com", "metrics.bestbuy.com", "analytics.homedepot.com", "metrics.lowes.com",
  "analytics.macys.com", "metrics.nordstrom.com", "analytics.kohls.com", "metrics.gap.com",
  "analytics.nike.com", "metrics.adidas.com",
  "metrics.chase.com", "analytics.bankofamerica.com", "metrics.wellsfargo.com",
  "analytics.att.com", "metrics.verizon.com", "analytics.t-mobile.com",
  "metrics.comcast.com", "analytics.xfinity.com", "metrics.delta.com",
  "analytics.united.com", "metrics.aa.com", "analytics.marriott.com",
  "metrics.hilton.com", "analytics.hyatt.com", "metrics.ihg.com",
  "analytics.expedia.com", "metrics.booking.com", "analytics.airbnb.com",
  "metrics.uber.com", "analytics.lyft.com", "metrics.doordash.com",
  "analytics.instacart.com", "metrics.wayfair.com", "analytics.chewy.com",
  "metrics.petsmart.com", "analytics.petco.com",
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
]);

export const CNAME_TRACKER_TARGETS: string[] = [
  "eulerian.net", "at-o.net", "omtrdc.net", "2o7.net", "adobedc.net", "mm7.net", "keyade.com",
  "pstats.com", "webtrends.com", "wt-eu02.net", "demdex.net", "everesttech.net", "cquotient.com",
  "rqtrk.com", "audienceinsights.io",
];

export { DNSSEC_INVALID, DNSSEC_VALID } from "../../../shared/scoring";

export const BASELINE_DATE = "2026-12-03";
export const BASELINE: Array<{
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
  { key: "controld-p1", ads: [0, 14], trackers: [0, 14], malware: [7, 21], nrd: [0, 33] },
  { key: "controld-p2", ads: [11, 14], trackers: [12, 14], malware: [7, 21], nrd: [0, 33] },
  { key: "hagezi-pro", ads: [10, 14], trackers: [13, 14], malware: [0, 21], nrd: [0, 33] },
  { key: "hagezi-ultimate", ads: [13, 14], trackers: [14, 14], malware: [1, 21], nrd: [0, 33] },
  { key: "cleanbrowsing-security", ads: [0, 14], trackers: [0, 14], malware: [6, 21], nrd: [0, 33] },
  { key: "cleanbrowsing-family", ads: [1, 14], trackers: [1, 14], malware: [6, 21], nrd: [0, 33] },
  { key: "opendns", ads: [0, 14], trackers: [0, 14], malware: [4, 21], nrd: [1, 33] },
  { key: "opendns-familyshield", ads: [0, 14], trackers: [0, 14], malware: [4, 21], nrd: [1, 33] },
];
