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
  high_risk_licenses?: number;
  posture_findings?: number;
  active_vex_count?: number;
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
  git_repo?: string;
  git_commit?: string;
  image_ref?: string;
  image_spec?: string;
  image_signed?: boolean;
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
  license?: string;
  license_risk?: string;
  loaded_in_memory?: boolean;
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
  loaded_in_memory?: boolean;
  vex_status?: string;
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
  confirmed_loaded?: boolean;
  vex_status?: string;
  vex_justification?: string;
  vex_expires_at?: string;
  is_suppressed?: boolean;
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
  role?: string;
  allowed_teams?: string[];
  can_admin?: boolean;
  can_write_vex?: boolean;
  rbac_enabled?: boolean;
  is_demo_override?: boolean;
  available_teams?: string[];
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

export interface GlobalSearchHit {
  category: 'vulnerability' | 'library' | 'application' | 'runtime' | 'certificate' | 'host' | string;
  id: string;
  title: string;
  subtitle: string;
  badge?: string;
  severity?: string;
  app_id?: string;
  app_name?: string;
  team?: string;
  exposure?: string;
}

export interface GlobalSearchResponse {
  query: string;
  total_hits: number;
  affected_apps_count: number;
  exposed_apps_count: number;
  hits: GlobalSearchHit[];
  incident_brief_markdown: string;
}

export interface LicenseFinding {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  criticality: string;
  hostname: string;
  package_name: string;
  version: string;
  ecosystem: string;
  source_dir: string;
  license: string;
  risk: 'high' | 'medium' | 'low' | 'unknown' | string;
  reason: string;
}

export interface LicenseSummaryResponse {
  total_components: number;
  licensed_components: number;
  risk_counts: Record<string, number>;
  top_licenses: CountItem[];
  findings: LicenseFinding[];
}

export interface TeamScorecard {
  team: string;
  business_unit: string;
  app_count: number;
  score: number;
  grade: string;
  eol_count: number;
  kev_count: number;
  exploitable_cves: number;
  expiring_certs: number;
  shadow_count: number;
  high_risk_licenses: number;
  provenance_coverage_pct: number;
}

export interface DailyMetricPoint {
  date: string;
  total_apps: number;
  total_hosts: number;
  total_processes: number;
  eol_processes: number;
  eol_hosts: number;
  shadow_processes: number;
  unique_cves: number;
  kev_count: number;
  exploitable_cves: number;
  expired_certs: number;
  expiring_certs: number;
  high_risk_licenses: number;
  avg_hygiene_score: number;
}

export interface DXCatalogEntity {
  identifier: string;
  name: string;
  type: string;
  owner_team: string;
  domain: string;
  properties: Record<string, unknown>;
}

export interface ScorecardsResponse {
  org_score: number;
  org_grade: string;
  generated_at: string;
  teams: TeamScorecard[];
  trends: DailyMetricPoint[];
  dx_catalog_preview: DXCatalogEntity[];
}

export interface PolicyRule {
  id: string;
  name: string;
  severity: string;
  enabled: boolean;
  type: string;
  max_days?: number;
  environment?: string;
  criticality?: string;
  description: string;
}

export interface PolicyViolation {
  rule_id: string;
  rule_name: string;
  severity: string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  target: string;
  message: string;
  remediation: string;
}

export interface PolicyRuleResult {
  rule: PolicyRule;
  status: 'PASS' | 'FAIL' | string;
  violation_count: number;
  violations: PolicyViolation[];
}

export interface PolicyEvaluationReport {
  overall_status: 'PASS' | 'FAIL' | string;
  fail_on: string;
  policy_source: string;
  evaluated_at: string;
  total_rules: number;
  passed_rules: number;
  failed_rules: number;
  total_violations: number;
  results: PolicyRuleResult[];
}

export interface TopologyNode {
  id: string;
  label: string;
  kind: 'app' | 'datastore' | 'external' | string;
  environment?: string;
  team?: string;
  business_unit?: string;
  criticality?: string;
  exposure?: string;
  runtimes?: string[];
  critical_cves: number;
  kev_count: number;
  posture_count: number;
  has_eol: boolean;
  risk_tier: 'critical' | 'high' | 'medium' | 'clean' | string;
}

export interface TopologyEdge {
  id: string;
  source_id: string;
  target_id: string;
  protocol: string;
  port: number;
  is_attack_path: boolean;
}

export interface AttackPath {
  id: string;
  severity: string;
  entry_app_id: string;
  entry_label: string;
  target_label: string;
  node_ids: string[];
  summary: string;
  reason: string;
}

export interface ServiceTopologyResponse {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  attack_paths: AttackPath[];
  total_services: number;
  total_edges: number;
  datastore_count: number;
}

export interface SecurityFindingView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform: string;
  check_id: string;
  severity: string;
  title: string;
  detail: string;
  remediation: string;
  pid: number;
  process_name: string;
  served_dir: string;
  last_seen_at: string;
}

export interface PostureSummaryResponse {
  total_findings: number;
  severity_counts: Record<string, number>;
  check_counts: Record<string, number>;
  findings: SecurityFindingView[];
}

export interface VEXStatement {
  id?: number;
  cve_id: string;
  app_id: string;
  app_name?: string;
  team?: string;
  status: 'not_affected' | 'risk_accepted' | 'in_triage' | 'fixed_pending_deploy' | string;
  justification?: string;
  impact_statement?: string;
  author?: string;
  expires_at?: string;
  is_expired?: boolean;
  updated_at?: string;
}

export interface SlackDigestResponse {
  generated_at: string;
  webhook_configured: boolean;
  sent: boolean;
  delivery_note?: string;
  summary_text: string;
  slack_payload: Record<string, unknown>;
}

export interface ServiceNowPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  instance_url?: string;
  cmdb_records: Record<string, unknown>[];
  incidents: Record<string, unknown>[];
  synced_count?: number;
  created_count?: number;
  updated_count?: number;
  pulled_cmdb_count?: number;
  closed_incidents_count?: number;
  closed_correlation_ids?: string[];
  sync_note?: string;
}

export interface AIFixKit {
  app_id: string;
  app_name: string;
  environment: string;
  git_repo?: string;
  git_commit?: string;
  generated_at: string;
  action_count: number;
  vex_skipped_count: number;
  high_risk_license_count: number;
  posture_issue_count: number;
  renovate_json: string;
  claude_code_prompt: string;
  copilot_prompt: string;
  verification_script: string;
}

export interface AuditEvent {
  seq: number;
  timestamp: string;
  action: string;
  actor: string;
  role?: string;
  source_ip?: string;
  target?: string;
  status: string;
  details?: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditLogResponse {
  file_sink_enabled: boolean;
  chain_verified: boolean;
  total_events: number;
  events: AuditEvent[];
}

export interface MCPResponse {
  jsonrpc: string;
  id?: number | string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

export interface AgentHealthView {
  agent_id: string;
  host_id: string;
  hostname: string;
  app_id: string;
  agent_version: string;
  platform: string;
  os_name: string;
  syft_available: boolean;
  syft_version?: string;
  last_duration_ms: number;
  mtls_cn?: string;
  mtls_cert_not_after?: string;
  mtls_days_remaining?: number;
  mtls_status: 'valid' | 'expiring_soon' | 'expired' | 'none' | string;
  status: 'online' | 'stale' | 'offline' | string;
  version_drift: boolean;
  snapshot_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AgentFleetSummary {
  server_version: string;
  total_agents: number;
  online_agents: number;
  stale_agents: number;
  offline_agents: number;
  mtls_authenticated: number;
  mtls_expiring_soon: number;
  mtls_expired: number;
  version_drift_agents: number;
  syft_enabled_agents: number;
  agents: AgentHealthView[];
}

export interface DXSyncResponse {
  generated_at: string;
  live_connected: boolean;
  endpoint?: string;
  total_entities: number;
  synced_count: number;
  sync_note: string;
  entities: DXCatalogEntity[];
}

export interface TeamsCardResponse {
  generated_at: string;
  webhook_configured: boolean;
  sent: boolean;
  delivery_note?: string;
  summary_text: string;
  adaptive_card: Record<string, unknown>;
}

export interface JiraIssuePreview {
  app_id: string;
  app_name: string;
  team: string;
  dedup_label: string;
  summary: string;
  priority: string;
  action_count: number;
  remote_issue_key?: string;
}

export interface JiraPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  project_key: string;
  issues: JiraIssuePreview[];
  created_count?: number;
  updated_count?: number;
  sync_note?: string;
}

export interface PagerDutyPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  triggered_count?: number;
  events: Record<string, unknown>[];
  sync_note?: string;
}

export interface EnrollmentTokenResponse {
  token: string;
  token_hash: string;
  label: string;
  app_name?: string;
  environment: string;
  team?: string;
  max_uses: number;
  expires_at: string;
  enroll_command: string;
}

export interface EnclaveStatusView {
  enclave_id: string;
  region: string;
  description?: string;
  apps_count: number;
  hosts_count: number;
  processes_count: number;
  kev_count: number;
  critical_cves: number;
  eol_processes: number;
  payload_sha256: string;
  last_rollup_at: string;
  status: 'online' | 'stale' | 'offline' | string;
}

export interface FederationEnclavesResponse {
  total_enclaves: number;
  enclaves: EnclaveStatusView[];
}

export interface SBOMDiffEntry {
  name: string;
  ecosystem: string;
  type: string;
  version?: string;
  old_version?: string;
  new_version?: string;
  purl?: string;
  source_dir?: string;
}

export interface SBOMDiffResponse {
  app_id: string;
  app_name: string;
  environment: string;
  has_previous: boolean;
  from_snapshot_id?: number;
  from_collected_at?: string;
  to_snapshot_id?: number;
  to_collected_at?: string;
  added_count: number;
  removed_count: number;
  upgraded_count: number;
  unchanged_count: number;
  added: SBOMDiffEntry[];
  removed: SBOMDiffEntry[];
  upgraded: SBOMDiffEntry[];
}

export interface ImpactAppRef {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
}

export interface RemediationImpactItem {
  rank: number;
  package_name: string;
  ecosystem: string;
  current_versions: string[];
  recommended_version: string;
  cves_eliminated: number;
  kev_eliminated: number;
  critical_eliminated: number;
  high_eliminated: number;
  confirmed_loaded_eliminated: number;
  attack_paths_broken: number;
  affected_apps_count: number;
  affected_apps: ImpactAppRef[];
  cve_ids: string[];
  upgrade_command: string;
  impact_score: number;
}

export interface RemediationImpactSummary {
  top_n: number;
  total_open_cves: number;
  total_kevs: number;
  total_attack_paths: number;
  top_n_cves_eliminated: number;
  top_n_cve_pct: number;
  top_n_kevs_eliminated: number;
  top_n_kev_pct: number;
  top_n_attack_paths_broken: number;
  headline: string;
}

export interface RemediationImpactResponse {
  generated_at: string;
  limit: number;
  summary: RemediationImpactSummary;
  top_fixes: RemediationImpactItem[];
}
