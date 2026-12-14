export interface CountItem {
  label: string;
  count: number;
}

export interface AppSummary {
  id: string;
  name: string;
  environment: string;
  team: string;
  owner: string;
  business_unit: string;
  criticality: string;
  tags: Record<string, string>;
  last_seen_at: string;
  host_count: number;
  process_count: number;
  component_count: number;
  runtimes: string[];
  platforms: string[];
  vuln_counts: Record<string, number>;
  has_eol?: boolean;
  has_shadow?: boolean;
  oldest_artifact_days?: number;
}

export interface OverviewResponse {
  server_version?: string;
  total_apps: number;
  total_hosts: number;
  total_processes: number;
  total_components: number;
  total_vuln_instances: number;
  unique_cves: number;
  kev_count?: number;
  exploitable_cves?: number;
  eol_processes?: number;
  eol_hosts?: number;
  shadow_processes?: number;
  legacy_processes?: number;
  expiring_certs?: number;
  expired_certs?: number;
  recent_changes?: number;
  severity_counts: Record<string, number>;
  runtime_breakdown: CountItem[];
  os_breakdown: CountItem[];
  platform_breakdown: CountItem[];
  env_breakdown: CountItem[];
  top_vulnerable_apps: AppSummary[];
}

export interface ProcessView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team?: string;
  business_unit?: string;
  host_id: string;
  hostname: string;
  platform: string;
  os_name: string;
  os_distro?: string;
  os_version?: string;
  pid: number;
  user: string;
  name: string;
  exe: string;
  cmdline: string;
  cwd: string;
  served_dir: string;
  entrypoint: string;
  runtime: string;
  runtime_version: string;
  runtime_detail: string;
  framework: string;
  listening_ports: number[];
  listening_bindings?: string[];
  exposure?: string;
  memory_rss_mb: number;
  artifact_modified_at?: string;
  artifact_age_days?: number;
  is_unmapped?: boolean;
  eol_status?: string;
  eol_date?: string;
  latest_cycle?: string;
  os_eol_status?: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
  last_seen_at: string;
}

export interface ComponentView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  host_id: string;
  hostname: string;
  type: string;
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  source_dir: string;
  scanner: string;
  vuln_count: number;
  max_severity: string;
}

export interface HostSummary {
  id: string;
  hostname: string;
  os: string;
  os_name: string;
  os_version: string;
  os_distro: string;
  kernel_version: string;
  arch: string;
  platform: string;
  k8s_namespace?: string;
  k8s_pod?: string;
  k8s_node?: string;
  ip_addresses: string[];
  cpus: number;
  memory_mb: number;
  last_seen_at: string;
  app_count: number;
  process_count: number;
  vuln_count: number;
  runtimes: string[];
  os_eol_status?: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
}

export interface RuntimeMatrixRow {
  runtime: string;
  runtime_version: string;
  eol_status?: string;
  eol_date?: string;
  latest_cycle?: string;
  instance_count: number;
  app_count: number;
  host_count: number;
  apps: string[];
  processes: ProcessView[];
}

export interface VulnImpactTarget {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform: string;
  exposure?: string;
  package_name: string;
  installed_version: string;
  fixed_version: string;
  ecosystem: string;
  source_dir: string;
  purl: string;
}

export interface VulnerabilitySummary {
  id: string;
  aliases: string[];
  severity: string;
  cvss_score: number;
  summary: string;
  details: string;
  references: string[];
  published_at: string;
  source: string;
  is_kev?: boolean;
  epss_score?: number;
  epss_percentile?: number;
  reachability?: string;
  affected_apps: number;
  affected_hosts: number;
  blast_radius: VulnImpactTarget[];
}

export interface AppDetailResponse {
  app: AppSummary;
  hosts: HostSummary[];
  processes: ProcessView[];
  components: ComponentView[];
  vulnerabilities: VulnerabilitySummary[];
  tls_certs?: TLSCertView[];
}

export interface TLSCertView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  host_id: string;
  hostname: string;
  port: number;
  source: string;
  subject_cn: string;
  issuer: string;
  not_before: string;
  not_after: string;
  days_until_expiry: number;
  is_expired: boolean;
  is_self_signed: boolean;
  signature_algo: string;
  weak_algo: boolean;
  status: string;
  process_name: string;
  served_dir: string;
  last_seen_at: string;
}

export interface ChangeEvent {
  id: number;
  occurred_at: string;
  app_id: string;
  app_name: string;
  host_id: string;
  hostname: string;
  event_type: string;
  severity: string;
  summary: string;
  details: string;
}

export interface ComplianceControl {
  id: string;
  article: string;
  title: string;
  status: 'PASS' | 'WARN' | 'FAIL' | string;
  metric: string;
  details: string;
  affected_apps: string[];
}

export interface ComplianceReport {
  framework: string;
  title: string;
  generated_at: string;
  score_percent: number;
  passed_controls: number;
  warn_controls: number;
  failed_controls: number;
  total_controls: number;
  sha256_digest: string;
  controls: ComplianceControl[];
  markdown_report: string;
}

export interface AuthStatus {
  sso_enabled: boolean;
  provider?: string;
  demo_mode: boolean;
  authenticated: boolean;
  user?: {
    email: string;
    name: string;
    picture?: string;
    domain?: string;
  };
  login_url?: string;
}

export interface SyncStatus {
  syncing: boolean;
  grype_available: boolean;
  osv_enabled: boolean;
  last_sync_at?: string;
  last_match_count: number;
}

export interface RemediationStep {
  priority: string;
  category: string;
  title: string;
  impact: string;
  target: string;
  action: string;
  command?: string;
  cve_ids?: string[];
  is_kev?: boolean;
}

export interface RemediationBrief {
  app_id: string;
  app_name: string;
  environment: string;
  risk_score: number;
  risk_rating: string;
  generated_by: string;
  generated_at: string;
  executive_summary: string;
  ai_narrative?: string;
  steps: RemediationStep[];
  markdown_report: string;
}
