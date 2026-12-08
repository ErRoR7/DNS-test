import type { PrivacyCheckResult } from "../../../shared/types";
import type { ProviderDef } from "../data/catalog";
import { dohQuery } from "./doh";

/**
 * Probes privacy-relevant DNS protocol behaviors on a resolver:
 * 1. QNAME Minimization (RFC 9156) via `qnamemintest.internet.nl` TXT.
 * 2. EDNS Client Subnet (ECS) privacy via `o-o.myaddr.l.google.com` TXT.
 * 3. DNSSEC Authenticated Data (AD) flag on a signed domain (`cloudflare.com`).
 */
export async function checkResolverPrivacy(provider: ProviderDef): Promise<PrivacyCheckResult> {
  const [qnameRes, ecsRes, adRes] = await Promise.allSettled([
    dohQuery(provider.dohUrl, "qnamemintest.internet.nl", "TXT", 5000),
    dohQuery(provider.dohUrl, "o-o.myaddr.l.google.com", "TXT", 5000),
    dohQuery(provider.dohUrl, "cloudflare.com", "A", 5000),
  ]);

  let qname_minimization: PrivacyCheckResult["qname_minimization"] = "unknown";
  let qname_detail = "Probe failed or returned no TXT record.";
  if (qnameRes.status === "fulfilled") {
    const joined = (qnameRes.value.txts ?? []).join(" ").trim();
    if (joined) {
      qname_detail = joined;
      if (/HOORAY|minimi[sz]ation is enabled/i.test(joined)) qname_minimization = "pass";
      else if (/NO|not enabled|disabled/i.test(joined)) qname_minimization = "fail";
    }
  } else {
    qname_detail = qnameRes.reason instanceof Error ? qnameRes.reason.message : String(qnameRes.reason);
  }

  let ecs_privacy: PrivacyCheckResult["ecs_privacy"] = "unknown";
  let ecs_detail = "Probe failed or returned no TXT record.";
  if (ecsRes.status === "fulfilled") {
    const txts = ecsRes.value.txts ?? [];
    if (txts.length > 0) {
      ecs_detail = txts.join(" · ");
      const hasSubnet = txts.some((t) => /edns0-client-subnet/i.test(t));
      ecs_privacy = hasSubnet ? "ecs_sent" : "no_ecs";
    }
  } else {
    ecs_detail = ecsRes.reason instanceof Error ? ecsRes.reason.message : String(ecsRes.reason);
  }

  let dnssec_ad_flag: PrivacyCheckResult["dnssec_ad_flag"] = "unknown";
  let dnssec_ad_detail = "Probe failed.";
  if (adRes.status === "fulfilled") {
    const ans = adRes.value;
    if (ans.ad === true) {
      dnssec_ad_flag = "pass";
      dnssec_ad_detail = "AD=1 returned for signed domain cloudflare.com";
    } else if (ans.ad === false) {
      dnssec_ad_flag = "fail";
      dnssec_ad_detail = "AD=0 returned for signed domain cloudflare.com";
    }
  } else {
    dnssec_ad_detail = adRes.reason instanceof Error ? adRes.reason.message : String(adRes.reason);
  }

  return {
    provider_key: provider.key,
    label: provider.label,
    qname_minimization,
    qname_detail,
    ecs_privacy,
    ecs_detail,
    dnssec_ad_flag,
    dnssec_ad_detail,
  };
}
