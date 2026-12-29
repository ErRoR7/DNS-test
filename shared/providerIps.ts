/** True when a provider metadata string is non-empty and not a placeholder dash/N/A. */
export function hasRealValue(v: string | null | undefined): boolean {
  const t = v?.trim();
  if (!t) return false;
  return t !== "—" && t !== "-" && t.toLowerCase() !== "n/a";
}

function isValidIpv4(ip: string): boolean {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  return m.slice(1).every((oct) => Number(oct) <= 255);
}

/** Primary/secondary plain-DNS IPv4 + IPv6 pairs; falls back to parsing the
 *  legacy combined `ips` string so old data.json snapshots still render. */
export function providerIps(provider: {
  ips?: string;
  primaryIp?: string | null;
  secondaryIp?: string | null;
  primaryIpv6?: string | null;
  secondaryIpv6?: string | null;
} | undefined): {
  primary: string | null;
  secondary: string | null;
  primaryIpv6: string | null;
  secondaryIpv6: string | null;
} {
  if (!provider) return { primary: null, secondary: null, primaryIpv6: null, secondaryIpv6: null };
  const clean = (v: string | null | undefined) => (hasRealValue(v) ? v!.trim() : null);
  const v6 = { primaryIpv6: clean(provider.primaryIpv6), secondaryIpv6: clean(provider.secondaryIpv6) };
  const p = clean(provider.primaryIp);
  const s = clean(provider.secondaryIp);
  if (p) return { primary: p, secondary: s, ...v6 };
  // Respect explicit null (e.g. DoH/DoT-only providers) instead of re-parsing a legacy ips string.
  if (provider.primaryIp === null || provider.secondaryIp === null) {
    return { primary: null, secondary: s, ...v6 };
  }
  const parts = (provider.ips ?? "").split(/[·,\s]+/).filter(isValidIpv4);
  return { primary: parts[0] ?? null, secondary: parts[1] ?? null, ...v6 };
}
