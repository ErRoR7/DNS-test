import { z } from "zod";

export const providerSchema = z.object({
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

export type Provider = z.infer<typeof providerSchema>;

export const runSchema = z.object({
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
  score_flags: z.array(z.string()).nullable().optional(),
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

export type Run = z.infer<typeof runSchema>;

export const sampleInfoSchema = z.object({
  category: z.string(),
  valid_domains: z.number(),
  raw_count: z.number(),
  source_date: z.string(),
  fetched_at: z.string(),
});

export type SampleInfo = z.infer<typeof sampleInfoSchema>;

export const jobSchema = z.object({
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

export type Job = z.infer<typeof jobSchema>;

export const detailEntrySchema = z.object({
  domain: z.string(),
  status: z.string(),
  rcode: z.number().optional(),
  ede: z.array(z.number()).optional(),
  ips: z.array(z.string()).optional(),
  source: z.string().optional(),
  canaryRcode: z.number().nullable().optional(),
});

export type DetailEntry = z.infer<typeof detailEntrySchema>;

export const runDetailSchema = z.object({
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

export type RunDetail = z.infer<typeof runDetailSchema>;

export const customProviderSchema = z.object({
  id: z.number(),
  label: z.string(),
  doh_url: z.string(),
});

export type CustomProvider = z.infer<typeof customProviderSchema>;

export const sampleDomainCategorySchema = z.object({
  category: z.string(),
  domains: z.array(z.object({ domain: z.string(), source: z.string().nullable() })),
});

export const diffCategorySchema = z.object({
  category: z.string(),
  only_a: z.array(z.string()),
  only_b: z.array(z.string()),
  both_blocked: z.number(),
  both_allowed: z.number(),
});

export type DiffCategory = z.infer<typeof diffCategorySchema>;

export interface ActionMap {
  getCatalog: { req: Record<string, never>; res: { providers: Provider[] } };
  getSampleInfo: {
    req: Record<string, never>;
    res: { samples: SampleInfo[]; sample_set_id: string; note: string | null };
  };
  getSampleDomains: {
    req: Record<string, never>;
    res: {
      sample_set_id: string;
      categories: Array<{ category: string; domains: Array<{ domain: string; source: string | null }> }>;
    };
  };
  refreshSamples: {
    req: { force?: boolean };
    res: { samples: SampleInfo[]; sample_set_id: string; note: string | null };
  };
  validateProvider: { req: { dohUrl: string }; res: { ok: boolean; message: string } };
  runTest: {
    req: { providerKey?: string; dohUrl?: string; label?: string; customDomains?: string[] };
    res: { run: Run };
  };
  baselineAll: {
    req: Record<string, never>;
    res: { enqueued: number; skipped_duplicates: number; sample_set_id: string };
  };
  enqueueTests: {
    req: {
      items: Array<{ providerKey?: string; dohUrl?: string; label?: string }>;
      kind?: "single" | "baseline";
      customDomains?: string[];
    };
    res: { job_ids: number[]; enqueued: string[]; skipped_duplicates: string[] };
  };
  processQueue: { req: Record<string, never>; res: { processed: number; busy: boolean } };
  getQueueStatus: { req: Record<string, never>; res: { jobs: Job[]; queued: number; running: number } };
  cancelJob: { req: { jobId: number }; res: { ok: boolean; message: string } };
  listRuns: { req: { limit?: number }; res: { runs: Run[] } };
  getRunDetail: { req: { runId: number }; res: { detail: RunDetail | null } };
  diffRuns: {
    req: { runA: number; runB: number };
    res: { sample_mismatch: boolean; sample_a: string; sample_b: string; categories: DiffCategory[] };
  };
  exportRuns: { req: Record<string, never>; res: { json: string; csv: string; count: number } };
  deleteRun: { req: { runId: number }; res: { ok: true } };
  listCustomProviders: { req: Record<string, never>; res: { providers: CustomProvider[] } };
  saveCustomProvider: { req: { label: string; dohUrl: string }; res: { id: number } };
  deleteCustomProvider: { req: { id: number }; res: { ok: true } };
  importBaseline: { req: Record<string, never>; res: { imported: number } };
  lookupDomain: {
    req: { domain: string; qtype?: "A" | "AAAA" | "CNAME" };
    res: { domain: string; qtype: string; results: DomainLookupResult[] };
  };
  probeProtocols: {
    req: { providerKey: string; domain?: string };
    res: { provider_key: string; label: string; domain: string; probes: ProtocolProbeResult[] };
  };
  checkPrivacyProtocols: {
    req: { providerKey: string };
    res: PrivacyCheckResult;
  };
  testCustomDns: {
    req: { address: string; label?: string };
    res: CustomDnsTestResult;
  };
}

export type SharedActionName = keyof ActionMap;

export const domainLookupResultSchema = z.object({
  provider_key: z.string(),
  label: z.string(),
  group: z.string(),
  doh_url: z.string(),
  status: z.enum(["blocked", "allowed", "error"]),
  rcode: z.number().nullable(),
  ede: z.array(z.number()),
  ips: z.array(z.string()),
  cnames: z.array(z.string()),
  latency_ms: z.number().nullable(),
  error: z.string().nullable(),
});

export type DomainLookupResult = z.infer<typeof domainLookupResultSchema>;

export const protocolProbeResultSchema = z.object({
  protocol: z.enum(["doh", "dot", "tcp53"]),
  target: z.string(),
  ok: z.boolean(),
  latency_ms: z.number().nullable(),
  rcode: z.number().nullable(),
  ips: z.array(z.string()),
  error: z.string().nullable(),
});

export type ProtocolProbeResult = z.infer<typeof protocolProbeResultSchema>;

export const privacyCheckResultSchema = z.object({
  provider_key: z.string(),
  label: z.string(),
  qname_minimization: z.enum(["pass", "fail", "unknown"]),
  qname_detail: z.string(),
  ecs_privacy: z.enum(["no_ecs", "ecs_sent", "unknown"]),
  ecs_detail: z.string(),
  dnssec_ad_flag: z.enum(["pass", "fail", "unknown"]),
  dnssec_ad_detail: z.string(),
});

export type PrivacyCheckResult = z.infer<typeof privacyCheckResultSchema>;

export const customDnsTestResultSchema = z.object({
  target: z.string(),
  protocol: z.enum(["doh", "dot", "tcp53"]),
  reachable: z.boolean(),
  latency_median_ms: z.number().nullable(),
  ads_blocked: z.number(),
  ads_tested: z.number(),
  trackers_blocked: z.number(),
  trackers_tested: z.number(),
  overblock_blocked: z.number(),
  overblock_tested: z.number(),
  dnssec_level: z.enum(["pass", "partial", "fail", "unknown"]),
  details: z.array(
    z.object({
      category: z.string(),
      domain: z.string(),
      status: z.enum(["blocked", "allowed", "error"]),
      rcode: z.number().nullable(),
    }),
  ),
  error: z.string().nullable(),
});

export type CustomDnsTestResult = z.infer<typeof customDnsTestResultSchema>;
