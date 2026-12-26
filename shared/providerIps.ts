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
  const v6 = { primaryIpv6: provider.primaryIpv6 ?? null, secondaryIpv6: provider.secondaryIpv6 ?? null };
  if (provider.primaryIp) return { primary: provider.primaryIp, secondary: provider.secondaryIp ?? null, ...v6 };
  const parts = (provider.ips ?? "").split(/[·,\s]+/).filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x));
  return { primary: parts[0] ?? null, secondary: parts[1] ?? null, ...v6 };
}
