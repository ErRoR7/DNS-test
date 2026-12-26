/** Primary/secondary plain-DNS IPv4 pair; falls back to parsing the legacy
 *  combined `ips` string so old data.json snapshots still render. */
export function providerIps(provider: { ips?: string; primaryIp?: string | null; secondaryIp?: string | null } | undefined): {
  primary: string | null;
  secondary: string | null;
} {
  if (!provider) return { primary: null, secondary: null };
  if (provider.primaryIp) return { primary: provider.primaryIp, secondary: provider.secondaryIp ?? null };
  const parts = (provider.ips ?? "").split(/[·,\s]+/).filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x));
  return { primary: parts[0] ?? null, secondary: parts[1] ?? null };
}

