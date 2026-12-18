import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import App from '../App';
import { setDemoRoleHeader } from '../api';

const appsList = [
  {
    id: 'order-fulfilment-api::prod',
    name: 'order-fulfilment-api',
    environment: 'prod',
    team: 'fulfilment-eng',
    owner: 'elena@example.org',
    business_unit: 'Commerce Platform',
    criticality: 'tier-1',
    tags: {},
    last_seen_at: '2026-12-14T12:00:00Z',
    host_count: 1,
    process_count: 1,
    component_count: 2,
    runtimes: ['kotlin 21.0.5'],
    platforms: ['kubernetes'],
    vuln_counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 },
    has_eol: false,
    has_shadow: false,
    oldest_artifact_days: 14,
  },
  {
    id: 'azure-billing-functions::prod',
    name: 'azure-billing-functions',
    environment: 'prod',
    team: 'finance-platform',
    owner: 'hannah@example.org',
    business_unit: 'Operations & Logistics',
    criticality: 'tier-2',
    tags: {},
    last_seen_at: '2026-12-14T12:00:00Z',
    host_count: 1,
    process_count: 1,
    component_count: 1,
    runtimes: ['dotnet 6.0'],
    platforms: ['azure-functions'],
    vuln_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
    has_eol: true,
    has_shadow: false,
    oldest_artifact_days: 1110,
  },
  {
    id: 'partner-portal-spa::prod',
    name: 'partner-portal-spa',
    environment: 'prod',
    team: 'digital-experience',
    owner: 'priya@example.org',
    business_unit: 'Digital Channels',
    criticality: 'tier-1',
    tags: {},
    last_seen_at: '2026-12-14T12:00:00Z',
    host_count: 1,
    process_count: 1,
    component_count: 3,
    runtimes: ['nginx 1.24.0'],
    platforms: ['vmware'],
    vuln_counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0 },
    has_eol: true,
    has_shadow: false,
    oldest_artifact_days: 1200,
  },
];

const overviewPayload = {
  server_version: '0.9.0',
  total_apps: 3,
  total_hosts: 3,
  total_processes: 3,
  total_components: 6,
  total_vuln_instances: 2,
  unique_cves: 2,
  kev_count: 1,
  eol_processes: 2,
  eol_hosts: 1,
  shadow_processes: 0,
  legacy_processes: 2,
  high_risk_licenses: 2,
  posture_findings: 4,
  active_vex_count: 2,
  severity_counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
  runtime_breakdown: [
    { label: 'kotlin 21.0.5', count: 1 },
    { label: 'dotnet 6.0', count: 1 },
    { label: 'nginx 1.24.0', count: 1 },
  ],
  os_breakdown: [
    { label: 'Alpine Linux 3.21.2', count: 1 },
    { label: 'Azure Functions / App Service UK South', count: 1 },
  ],
  platform_breakdown: [
    { label: 'kubernetes', count: 1 },
    { label: 'azure-functions', count: 1 },
    { label: 'vmware', count: 1 },
  ],
  env_breakdown: [{ label: 'prod', count: 3 }],
  top_vulnerable_apps: appsList,
};

const hostsPayload = [
  {
    id: 'k8s-pod-1',
    hostname: 'order-fulfilment-pod',
    os: 'linux',
    os_name: 'Alpine Linux',
    os_version: '3.21.2',
    os_distro: 'alpine',
    kernel_version: '6.6.32',
    arch: 'amd64',
    platform: 'kubernetes',
    ip_addresses: ['10.0.0.1'],
    cpus: 4,
    memory_mb: 8192,
    app_count: 1,
    process_count: 1,
    vuln_count: 1,
    runtimes: ['kotlin 21.0.5'],
    last_seen_at: '2026-12-14T12:00:00Z',
  },
  {
    id: 'azure-sub-1',
    hostname: 'azure-functions-00001111',
    os: 'linux',
    os_name: 'Azure Functions / App Service',
    os_version: 'UK South',
    os_distro: 'azure',
    kernel_version: 'serverless',
    arch: 'serverless',
    platform: 'azure-functions',
    ip_addresses: [],
    cpus: 0,
    memory_mb: 0,
    app_count: 1,
    process_count: 1,
    vuln_count: 0,
    runtimes: ['dotnet 6.0'],
    last_seen_at: '2026-12-14T12:00:00Z',
  },
];

const componentsPayload = [
  {
    id: 1,
    app_id: 'partner-portal-spa::prod',
    app_name: 'partner-portal-spa',
    environment: 'prod',
    host_id: 'vmw-spa-01',
    hostname: 'vmw-portal-01',
    type: 'library',
    name: 'jquery',
    version: '3.4.1',
    purl: 'pkg:npm/jquery@3.4.1',
    ecosystem: 'npm',
    source_dir: '/var/www/partner-portal/dist',
    scanner: 'native-frontend',
    license: 'MIT',
    license_risk: 'low',
    vuln_count: 1,
    max_severity: 'MEDIUM',
  },
];

const vulnsPayload = [
  {
    id: 'CVE-2021-44228',
    aliases: ['GHSA-jfh8-c2jp-5v3q'],
    severity: 'CRITICAL',
    cvss_score: 10.0,
    summary: 'Apache Log4j2 JNDI RCE (Log4Shell)',
    details: 'Actively exploited remote code execution vulnerability in log4j-core.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],
    published_at: '2021-12-10T00:00:00Z',
    source: 'osv.dev',
    is_kev: true,
    epss_score: 0.975,
    epss_percentile: 0.999,
    reachability: 'internet-exposed',
    affected_apps: 1,
    affected_hosts: 1,
    blast_radius: [
      {
        app_id: 'order-fulfilment-api::prod',
        app_name: 'order-fulfilment-api',
        environment: 'prod',
        team: 'fulfilment-eng',
        host_id: 'k8s-pod-1',
        hostname: 'order-fulfilment-pod',
        platform: 'kubernetes',
        package_name: 'log4j-core',
        installed_version: '2.14.1',
        fixed_version: '2.17.1',
        ecosystem: 'Maven',
        source_dir: '/opt/fulfilment',
        purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      },
    ],
  },
  {
    id: 'CVE-2020-11022',
    aliases: ['GHSA-gxr4-xjj5-5px2'],
    severity: 'MEDIUM',
    cvss_score: 6.1,
    summary: 'jQuery XSS vulnerability in htmlPrefilter',
    details: 'jQuery prior to 3.5.0 allows XSS.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022'],
    published_at: '2020-04-29T00:00:00Z',
    source: 'osv.dev',
    is_kev: false,
    epss_score: 0.032,
    epss_percentile: 0.45,
    reachability: 'local-only',
    affected_apps: 1,
    affected_hosts: 1,
    blast_radius: [
      {
        app_id: 'partner-portal-spa::prod',
        app_name: 'partner-portal-spa',
        environment: 'prod',
        team: 'digital-experience',
        host_id: 'vmw-spa-01',
        hostname: 'vmw-portal-01',
        platform: 'vmware',
        package_name: 'jquery',
        installed_version: '3.4.1',
        fixed_version: '3.5.0',
        ecosystem: 'npm',
        source_dir: '/var/www/partner-portal/dist',
        purl: 'pkg:npm/jquery@3.4.1',
      },
    ],
  },
];

beforeEach(() => {
  setDemoRoleHeader('');
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const ok = (data: unknown) =>
        new Response(JSON.stringify(data), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      if (url.includes('/api/v1/auth/me')) {
        const roleHdr = (init?.headers as Record<string, string> | undefined)?.['X-Karon-Demo-Role'] || '';
        return ok({
          sso_enabled: false,
          demo_mode: true,
          authenticated: true,
          role: roleHdr || 'admin',
          can_write_vex: roleHdr !== 'security_auditor',
        });
      }
      if (url.includes('/api/v1/topology')) {
        return ok({
          nodes: [
            {
              id: 'order-fulfilment-api::prod',
              label: 'order-fulfilment-api',
              kind: 'app',
              criticality: 'tier-1',
              exposure: 'internet-exposed',
              critical_cves: 1,
              kev_count: 1,
              posture_count: 0,
              has_eol: false,
              risk_tier: 'critical',
            },
            {
              id: 'datastore::orders-pg:5432',
              label: 'POSTGRES (orders-pg:5432)',
              kind: 'datastore',
              criticality: 'tier-1',
              critical_cves: 0,
              kev_count: 0,
              posture_count: 0,
              has_eol: false,
              risk_tier: 'medium',
            },
          ],
          edges: [
            {
              id: 'e1',
              source_id: 'order-fulfilment-api::prod',
              target_id: 'datastore::orders-pg:5432',
              protocol: 'postgres',
              port: 5432,
              is_attack_path: true,
            },
          ],
          attack_paths: [
            {
              id: 'ap-1',
              severity: 'CRITICAL',
              entry_app_id: 'order-fulfilment-api::prod',
              entry_label: 'order-fulfilment-api',
              target_label: 'POSTGRES (orders-pg:5432)',
              node_ids: ['order-fulfilment-api::prod', 'datastore::orders-pg:5432'],
              summary: 'order-fulfilment-api → POSTGRES (orders-pg:5432)',
              reason: 'Actively exploited CISA KEV (1) on entry workload with live path to POSTGRES',
            },
          ],
          total_services: 3,
          total_edges: 1,
          datastore_count: 1,
        });
      }
      if (url.includes('/api/v1/posture')) {
        return ok({
          total_findings: 2,
          severity_counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0 },
          check_counts: { 'debug-port-exposed': 1, 'secret-in-cmdline': 1 },
          findings: [
            {
              id: 1,
              app_id: 'order-fulfilment-api::prod',
              app_name: 'order-fulfilment-api',
              environment: 'prod',
              team: 'fulfilment-eng',
              host_id: 'k8s-pod-1',
              hostname: 'order-fulfilment-pod',
              platform: 'kubernetes',
              check_id: 'debug-port-exposed',
              severity: 'CRITICAL',
              title: 'Remote debugger enabled on live java workload on port 5005',
              detail: 'JDWP exposed on network port 5005.',
              remediation: 'Remove -agentlib:jdwp from startup flags.',
              pid: 18,
              process_name: 'java',
              served_dir: '/opt/fulfilment',
              last_seen_at: '2026-12-14T12:00:00Z',
            },
          ],
        });
      }
      if (url.includes('/api/v1/vex')) {
        if (init?.method === 'POST') {
          return ok({ id: 99, cve_id: 'CVE-2021-44228', app_id: 'order-fulfilment-api::prod', status: 'risk_accepted' });
        }
        return ok([]);
      }
      if (url.includes('/api/v1/integrations/slack/digest')) {
        return ok({
          generated_at: '2026-12-14T12:00:00Z',
          webhook_configured: false,
          sent: false,
          delivery_note: 'Dry-run preview: set KARON_WEBHOOK_URL on karon-server.',
          summary_text: 'Karon Weekly Runtime & Cyber Digest — Hygiene 74/100 (Grade C)',
          slack_payload: { text: 'Karon Weekly Runtime & Cyber Digest', blocks: [] },
        });
      }
      if (url.includes('/api/v1/integrations/servicenow/')) {
        return ok({
          generated_at: '2026-12-14T12:00:00Z',
          live_connected: false,
          cmdb_records: [{ table: 'cmdb_ci_appl', name: 'order-fulfilment-api' }],
          incidents: [{ table: 'incident', short_description: '[Karon P0 KEV] CVE-2021-44228 on order-fulfilment-api' }],
          sync_note: 'Offline preview mode',
        });
      }
      if (url.includes('/api/v1/integrations/teams/')) {
        return ok({
          generated_at: '2026-12-17T12:00:00Z',
          webhook_configured: false,
          sent: false,
          delivery_note: 'Dry-run preview: set KARON_TEAMS_WEBHOOK_URL.',
          summary_text: 'Karon Runtime & Security Digest — Hygiene 82/100',
          adaptive_card: { type: 'message', attachments: [] },
        });
      }
      if (url.includes('/api/v1/integrations/jira/')) {
        return ok({
          generated_at: '2026-12-17T12:00:00Z',
          live_connected: false,
          project_key: 'SEC',
          issues: [
            {
              app_id: 'order-fulfilment-api::prod',
              app_name: 'order-fulfilment-api',
              team: 'fulfilment-eng',
              dedup_label: 'karon-app-order-fulfilment-api-prod',
              summary: '[Karon Remediation] order-fulfilment-api (prod): 2 live security/EOL action(s)',
              priority: 'Highest',
              action_count: 2,
            },
          ],
          sync_note: 'Offline preview mode: set KARON_JIRA_*',
        });
      }
      if (url.includes('/api/v1/integrations/pagerduty/')) {
        return ok({
          generated_at: '2026-12-17T12:00:00Z',
          live_connected: false,
          events: [{ dedup_key: 'karon-kev::order-fulfilment-api::prod::CVE-2021-44228' }],
          sync_note: 'Offline preview mode: set KARON_PAGERDUTY_ROUTING_KEY',
        });
      }
      if (url.includes('/api/v1/enrollment/tokens')) {
        return ok({
          token: 'krn_enroll_test123',
          token_hash: 'abc123',
          label: 'prod-fleet',
          environment: 'prod',
          max_uses: 5,
          expires_at: '2026-12-17T13:00:00Z',
          enroll_command: 'karon-agent --server=https://karon.internal:8080 --enroll-token=krn_enroll_test123 --enroll-dir=/var/lib/karon/pki',
        });
      }
      if (url.includes('/api/v1/remediation/impact')) {
        return ok({
          generated_at: '2026-12-17T15:00:00Z',
          limit: 3,
          summary: {
            top_n: 1,
            total_open_cves: 1,
            total_kevs: 1,
            total_attack_paths: 1,
            top_n_cves_eliminated: 1,
            top_n_cve_pct: 100,
            top_n_kevs_eliminated: 1,
            top_n_kev_pct: 100,
            top_n_attack_paths_broken: 1,
            headline: 'Fixing the top 1 package eliminates 100% of CISA KEVs (1/1), 100% of open CVEs (1/1), breaks 1/1 live Attack Paths.',
          },
          top_fixes: [
            {
              rank: 1,
              package_name: 'log4j-core',
              ecosystem: 'maven',
              current_versions: ['2.14.1'],
              recommended_version: '2.17.1',
              cves_eliminated: 1,
              kev_eliminated: 1,
              critical_eliminated: 1,
              high_eliminated: 0,
              confirmed_loaded_eliminated: 1,
              attack_paths_broken: 1,
              affected_apps_count: 1,
              affected_apps: [{ app_id: 'order-fulfilment-api::prod', app_name: 'order-fulfilment-api', environment: 'prod', team: 'fulfilment-eng' }],
              cve_ids: ['CVE-2021-44228'],
              upgrade_command: 'Bump log4j-core to 2.17.1 in pom.xml / build.gradle',
              impact_score: 203,
            },
          ],
        });
      }
      if (url.includes('/sbom-diff')) {
        return ok({
          app_id: 'order-fulfilment-api::prod',
          app_name: 'order-fulfilment-api',
          environment: 'prod',
          has_previous: true,
          from_snapshot_id: 11,
          from_collected_at: '2026-12-17T10:00:00Z',
          to_snapshot_id: 12,
          to_collected_at: '2026-12-17T14:00:00Z',
          added_count: 1,
          removed_count: 1,
          upgraded_count: 1,
          unchanged_count: 14,
          added: [{ name: 'micrometer-core', ecosystem: 'maven', type: 'library', version: '1.13.4' }],
          removed: [{ name: 'commons-collections', ecosystem: 'maven', type: 'library', version: '3.2.1' }],
          upgraded: [{ name: 'log4j-core', ecosystem: 'maven', type: 'library', old_version: '2.14.1', new_version: '2.17.2' }],
        });
      }
      if (url.includes('/api/v1/federation/enclaves')) {
        return ok({
          total_enclaves: 1,
          enclaves: [
            {
              enclave_id: 'pci-cde-eu',
              region: 'eu-west-2',
              apps_count: 4,
              hosts_count: 8,
              processes_count: 14,
              kev_count: 0,
              critical_cves: 0,
              eol_processes: 0,
              payload_sha256: 'deadbeef',
              last_rollup_at: '2026-12-17T12:00:00Z',
              status: 'online',
            },
          ],
        });
      }
      if (url.includes('/api/v1/changes'))
        return ok([
          {
            id: 1,
            occurred_at: '2026-12-14T11:30:00Z',
            host_id: 'k8s-pod-1',
            hostname: 'order-fulfilment-pod',
            app_id: 'order-fulfilment-api::prod',
            app_name: 'order-fulfilment-api',
            event_type: 'runtime_changed',
            severity: 'warning',
            summary: 'Runtime drifted on order-fulfilment-pod: kotlin 17.0.9 -> 21.0.5',
            details: '/opt/fulfilment · upgraded JDK base image',
          },
          {
            id: 2,
            occurred_at: '2026-12-14T10:15:00Z',
            host_id: 'vmw-spa-01',
            hostname: 'vmw-portal-01',
            app_id: 'partner-portal-spa::prod',
            app_name: 'partner-portal-spa',
            event_type: 'cert_expiring',
            severity: 'critical',
            summary: 'TLS cert partners.example.org expires in 9 days',
            details: 'nginx /etc/nginx/ssl/partners.pem',
          },
        ]);
      if (url.includes('/api/v1/certificates'))
        return ok([
          {
            id: 10,
            host_id: 'vmw-spa-01',
            hostname: 'vmw-portal-01',
            app_id: 'partner-portal-spa::prod',
            app_name: 'partner-portal-spa',
            source: '/etc/nginx/ssl/partners.pem',
            port: 443,
            subject_cn: 'partners.example.org',
            issuer: 'Corporate Issuing CA',
            not_before: '2025-12-14T00:00:00Z',
            not_after: '2026-12-23T00:00:00Z',
            days_until_expiry: 9,
            status: 'expiring_soon',
            signature_algo: 'SHA256-RSA',
            weak_algo: false,
            is_self_signed: false,
          },
        ]);
      if (url.includes('/api/v1/compliance')) {
        const fw = url.includes('pci-dss') ? 'pci-dss' : 'dora';
        return ok({
          framework: fw,
          title: fw === 'pci-dss' ? 'PCI-DSS v4.0 Technical Readiness' : 'EU DORA (ICT Risk & Resilience)',
          generated_at: '2026-12-14T12:00:00Z',
          sha256_digest: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
          total_controls: 3,
          passed_controls: 2,
          warn_controls: 0,
          failed_controls: 1,
          score_percent: 67,
          controls: [
            {
              id: fw === 'pci-dss' ? 'PCI-6.3.3' : 'DORA-Art9',
              article: fw === 'pci-dss' ? 'Req 6.3.3' : 'Article 9',
              title: 'Zero Exploited KEV Vulnerabilities on Internet-Exposed Apps',
              status: 'FAIL',
              metric: '1 KEV found',
              details: 'Actively exploited CVE-2021-44228 detected on order-fulfilment-api.',
              affected_apps: ['order-fulfilment-api'],
            },
          ],
          markdown_report: '# Audit Report',
        });
      }
      if (url.includes('/api/v1/search')) {
        return ok({
          query: 'log4j',
          total_hits: 2,
          affected_apps_count: 1,
          exposed_apps_count: 1,
          hits: [
            {
              category: 'vulnerability',
              id: 'CVE-2021-44228',
              title: 'CVE-2021-44228',
              subtitle: 'Apache Log4j2 JNDI RCE · 1 app(s) affected',
              badge: 'CISA KEV',
              severity: 'CRITICAL',
              exposure: 'internet-exposed',
            },
            {
              category: 'library',
              id: 'comp-1',
              title: 'org.apache.logging.log4j:log4j-core@2.14.1',
              subtitle: 'order-fulfilment-api (order-fulfilment-pod) · /opt/fulfilment',
              badge: 'Maven · Apache-2.0',
              severity: 'CRITICAL',
              app_id: 'order-fulfilment-api::prod',
              app_name: 'order-fulfilment-api',
            },
          ],
          incident_brief_markdown:
            '## Karon Zero-Day Blast Radius Brief: `log4j`\n- **order-fulfilment-api** (team: `fulfilment-eng`) **[INTERNET-EXPOSED]**',
        });
      }
      if (url.includes('/api/v1/scorecards')) {
        return ok({
          org_score: 74,
          org_grade: 'C',
          generated_at: '2026-12-14T12:00:00Z',
          teams: [
            {
              team: 'fulfilment-eng',
              business_unit: 'Commerce Platform',
              app_count: 2,
              score: 82,
              grade: 'B',
              eol_count: 0,
              kev_count: 1,
              exploitable_cves: 1,
              expiring_certs: 0,
              shadow_count: 0,
              high_risk_licenses: 0,
              provenance_coverage_pct: 100,
            },
          ],
          trends: [
            {
              date: '2026-12-01',
              total_apps: 3,
              total_hosts: 3,
              total_processes: 3,
              eol_processes: 4,
              eol_hosts: 2,
              shadow_processes: 1,
              unique_cves: 5,
              kev_count: 2,
              exploitable_cves: 2,
              expired_certs: 1,
              expiring_certs: 1,
              high_risk_licenses: 2,
              avg_hygiene_score: 58,
            },
            {
              date: '2026-12-14',
              total_apps: 3,
              total_hosts: 3,
              total_processes: 3,
              eol_processes: 2,
              eol_hosts: 1,
              shadow_processes: 0,
              unique_cves: 2,
              kev_count: 1,
              exploitable_cves: 1,
              expired_certs: 0,
              expiring_certs: 1,
              high_risk_licenses: 2,
              avg_hygiene_score: 74,
            },
          ],
          dx_catalog_preview: [
            {
              identifier: 'order-fulfilment-api',
              name: 'order-fulfilment-api',
              type: 'service',
              owner_team: 'fulfilment-eng',
              domain: 'Commerce Platform',
              properties: { karon_hygiene_score: 85, karon_git_repo: 'https://github.com/acme-enterprise/order-fulfilment-api' },
            },
          ],
        });
      }
      if (url.includes('/api/v1/policies/evaluate')) {
        return ok({
          overall_status: 'FAIL',
          fail_on: 'high',
          policy_source: 'built-in-enterprise-defaults',
          evaluated_at: '2026-12-14T12:00:00Z',
          total_rules: 2,
          passed_rules: 1,
          failed_rules: 1,
          total_violations: 1,
          results: [
            {
              rule: {
                id: 'no-high-risk-licenses-tier1',
                name: 'No Strong Copyleft / Source-Available Licenses in Production',
                severity: 'high',
                enabled: true,
                type: 'no_high_risk_license',
                description: 'Flag AGPL/GPL/BSL/SSPL libraries in production.',
              },
              status: 'FAIL',
              violation_count: 1,
              violations: [
                {
                  rule_id: 'no-high-risk-licenses-tier1',
                  rule_name: 'No Strong Copyleft / Source-Available Licenses in Production',
                  severity: 'high',
                  app_id: 'order-fulfilment-api::prod',
                  app_name: 'order-fulfilment-api',
                  environment: 'prod',
                  team: 'fulfilment-eng',
                  target: 'com.itextpdf:itextpdf@5.5.13.3 (Maven)',
                  message: 'High-risk license AGPL-3.0-only — Strong network copyleft',
                  remediation: 'Replace with permissive alternative (MIT/Apache-2.0)',
                },
              ],
            },
            {
              rule: {
                id: 'no-shadow-unmapped',
                name: 'Zero Unmapped Shadow Processes',
                severity: 'medium',
                enabled: true,
                type: 'no_shadow_procs',
                description: 'Every process must map to an app.',
              },
              status: 'PASS',
              violation_count: 0,
              violations: [],
            },
          ],
        });
      }
      if (url.includes('/api/v1/licenses')) {
        return ok({
          total_components: 10,
          licensed_components: 8,
          risk_counts: { high: 2, medium: 1, low: 5, unknown: 2 },
          top_licenses: [
            { label: 'MIT', count: 4 },
            { label: 'AGPL-3.0-only', count: 1 },
          ],
          findings: [
            {
              app_id: 'order-fulfilment-api::prod',
              app_name: 'order-fulfilment-api',
              environment: 'prod',
              team: 'fulfilment-eng',
              criticality: 'tier-1',
              hostname: 'order-fulfilment-pod',
              package_name: 'com.itextpdf:itextpdf',
              version: '5.5.13.3',
              ecosystem: 'Maven',
              source_dir: '/opt/fulfilment',
              license: 'AGPL-3.0-only',
              risk: 'high',
              reason: 'Strong network copyleft (AGPL) — triggers source disclosure for SaaS/networked apps',
            },
          ],
        });
      }
      if (url.includes('/api/v1/overview')) return ok(overviewPayload);
      if (url.includes('/api/v1/renovate-preset.json')) {
        return ok({
          $schema: 'https://docs.renovatebot.com/renovate-schema.json',
          extends: ['config:recommended'],
          packageRules: [{ description: 'Org P0 Security Pin', prPriority: 100 }],
        });
      }
      if (url.includes('/api/v1/mcp')) {
        return ok({
          jsonrpc: '2.0',
          id: 1,
          result: {
            tools: [
              { name: 'karon_overview', description: 'Fleet overview' },
              { name: 'karon_search_blast_radius', description: 'Blast radius search' },
            ],
          },
        });
      }
      if (url.includes('/api/v1/audit')) {
        return ok({
          file_sink_enabled: true,
          chain_verified: true,
          total_events: 1,
          events: [
            {
              seq: 1,
              timestamp: '2026-12-15T11:00:00Z',
              action: 'snapshot.ingested',
              actor: 'mtls:prod-agent-01',
              role: 'agent',
              target: 'order-fulfilment-api::prod',
              status: 'ok',
              prev_hash: '0000',
              entry_hash: 'abcdef1234567890abcdef1234567890',
            },
          ],
        });
      }
      if (url.includes('/ai-prompts')) {
        return ok({
          app_id: 'partner-portal-spa::prod',
          app_name: 'partner-portal-spa',
          environment: 'prod',
          generated_at: '2026-12-15T11:00:00Z',
          action_count: 2,
          vex_skipped_count: 1,
          high_risk_license_count: 0,
          posture_issue_count: 0,
          renovate_json: '{\n  "$schema": "https://docs.renovatebot.com/renovate-schema.json",\n  "packageRules": [{"matchPackageNames": ["jquery"]}]\n}',
          claude_code_prompt: '<context>Remediate partner-portal-spa</context>\n<tasks>Upgrade jquery 3.4.1 -> 3.5.0</tasks>',
          copilot_prompt: '@workspace Create PR upgrading jquery 3.4.1 -> 3.5.0',
          verification_script: 'karon-agent --scan-image="dir:." --policy-fail-on=high',
        });
      }
      if (url.includes('/remediation')) {
        return ok({
          app_id: 'partner-portal-spa::prod',
          app_name: 'partner-portal-spa',
          environment: 'prod',
          risk_score: 75,
          risk_rating: 'CRITICAL',
          generated_by: 'karon-playbook-engine',
          generated_at: '2026-12-14T12:00:00Z',
          executive_summary: 'partner-portal-spa requires prioritized remediation for jQuery XSS and EOL Nginx.',
          steps: [
            {
              priority: 'P0',
              category: 'critical-cve',
              title: 'Upgrade jquery (3.4.1 → 3.5.0)',
              impact: 'Eliminates CVE-2020-11022',
              target: 'npm · /var/www/partner-portal/dist',
              action: 'Update jquery from 3.4.1 to 3.5.0 and rebuild SPA bundle.',
              command: 'npm install jquery@3.5.0 && npm audit',
              cve_ids: ['CVE-2020-11022'],
            },
          ],
          markdown_report: '# Remediation Brief\nnpm install jquery@3.5.0',
        });
      }
      if (url.includes('/api/v1/apps/azure-billing-functions')) {
        return ok({
          app: appsList[1],
          hosts: [hostsPayload[1]],
          processes: [
            {
              id: 2,
              app_id: 'azure-billing-functions::prod',
              app_name: 'azure-billing-functions',
              environment: 'prod',
              host_id: 'azure-sub-1',
              hostname: 'azure-functions-00001111',
              platform: 'azure-functions',
              os_name: 'Azure Functions / App Service',
              pid: 5001,
              user: 'azure-app',
              name: 'func-invoice-sync',
              exe: 'DOTNET-ISOLATED|6.0',
              cmdline: 'azure:func-invoice-sync',
              cwd: '/subscriptions/00001111/sites/func-invoice-sync',
              served_dir: '/subscriptions/00001111/sites/func-invoice-sync',
              entrypoint: 'func-invoice-sync.azurewebsites.net',
              runtime: 'dotnet',
              runtime_version: '6.0',
              runtime_detail: 'Azure Functions (DOTNET-ISOLATED|6.0)',
              framework: 'Azure Functions',
              listening_ports: [],
              memory_rss_mb: 0,
              last_seen_at: '2026-12-14T12:00:00Z',
            },
          ],
          components: [],
          vulnerabilities: [],
        });
      }
      if (url.includes('/api/v1/apps/partner-portal-spa')) {
        return ok({
          app: appsList[2],
          hosts: [hostsPayload[0]],
          processes: [],
          components: componentsPayload,
          vulnerabilities: [vulnsPayload[1]],
        });
      }
      if (url.includes('/api/v1/apps/')) {
        return ok({
          app: appsList[0],
          hosts: [hostsPayload[0]],
          processes: [
            {
              id: 1,
              app_id: 'order-fulfilment-api::prod',
              app_name: 'order-fulfilment-api',
              environment: 'prod',
              host_id: 'k8s-pod-1',
              hostname: 'order-fulfilment-pod',
              platform: 'kubernetes',
              os_name: 'Alpine Linux 3.21.2',
              pid: 18,
              user: 'appuser',
              name: 'java',
              exe: '/opt/java/bin/java',
              cmdline: 'java -jar /srv/fulfilment/app.jar',
              cwd: '/srv/fulfilment',
              served_dir: '/srv/fulfilment',
              entrypoint: 'app.jar',
              runtime: 'kotlin',
              runtime_version: '21.0.5',
              runtime_detail: 'Kotlin 2.0.21',
              framework: 'Spring Boot 3.3.4',
              listening_ports: [8080],
              memory_rss_mb: 512,
              git_repo: 'https://github.com/acme-enterprise/order-fulfilment-api',
              git_commit: '9a4f81c2e7b0',
              image_ref: 'ghcr.io/acme-enterprise/order-fulfilment-api:3.4.1',
              last_seen_at: '2026-12-14T12:00:00Z',
            },
          ],
          components: componentsPayload,
          vulnerabilities: vulnsPayload,
        });
      }
      if (url.includes('/api/v1/apps')) return ok(appsList);
      if (url.includes('/api/v1/runtimes')) return ok([]);
      if (url.includes('/api/v1/legacy')) return ok([]);
      if (url.includes('/api/v1/hosts')) return ok(hostsPayload);
      if (url.includes('/api/v1/components')) return ok(componentsPayload);
      if (url.includes('/api/v1/vulnerabilities/sync')) return ok({ matched: 2 });
      if (url.includes('/api/v1/vulnerabilities/status'))
        return ok({ syncing: false, grype_available: false, osv_enabled: true, last_match_count: 2 });
      if (url.includes('/api/v1/vulnerabilities')) return ok(vulnsPayload);
      return ok({});
    })
  );
});

describe('End-to-End Karon UI Flows', () => {
  it('switches across Landing Page workflow and quick start tabs and shows live telemetry summary', async () => {
    window.history.pushState({}, '', '/');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Live Demo Active · 3 apps/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Prioritize/i }));
    expect(screen.getByText(/Cut 500 alerts down to the three that matter/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Kubernetes (Helm)' }));
    expect(screen.getByText(/oci:\/\/ghcr\.io\/karon-sh\/charts\/karon/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Docker' }));
    expect(screen.getByText(/ghcr\.io\/karon-sh\/karon-server:latest/)).toBeInTheDocument();
  });

  it('drills into Applications -> azure-billing-functions -> all 4 sub-tabs -> Back -> partner-portal-spa', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // Navigate to Applications tab
    fireEvent.click(screen.getAllByText('Applications')[0]);
    await waitFor(() => screen.getByText('azure-billing-functions'));

    // Click azure-billing-functions (0 CVEs)
    fireEvent.click(screen.getByText('azure-billing-functions'));
    await waitFor(() => {
      expect(screen.getByText('Application Deep Dive')).toBeInTheDocument();
      expect(screen.getByText('Live Processes & Folders (1)')).toBeInTheDocument();
      expect(screen.getByText('Vulnerabilities (0)')).toBeInTheDocument();
    });

    // Click through all 4 sub-tabs
    fireEvent.click(screen.getByText('Vulnerabilities (0)'));
    await waitFor(() => {
      expect(screen.getByText(/No known CVEs matched/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('SBOM Components (0)'));
    fireEvent.click(screen.getByText('Hosts & OS (1)'));
    await waitFor(() => {
      expect(screen.getByText('azure-functions-00001111')).toBeInTheDocument();
    });

    // Navigate back and open partner-portal-spa (with frontend jQuery CVE)
    fireEvent.click(screen.getByText('Back to Applications'));
    await waitFor(() => screen.getByText('partner-portal-spa'));

    fireEvent.click(screen.getByText('partner-portal-spa'));
    await waitFor(() => {
      expect(screen.getByText('Vulnerabilities (1)')).toBeInTheDocument();
      expect(screen.getByText('SBOM Components (1)')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('SBOM Components (1)'));
    await waitFor(() => {
      expect(screen.getByText('jquery')).toBeInTheDocument();
      expect(screen.getByText('3.4.1')).toBeInTheDocument();
    });

    // Click Modernization Brief and verify grounded remediation plan renders
    fireEvent.click(screen.getByText('Modernization Brief'));
    await waitFor(() => {
      expect(screen.getByText('Risk Score: 75/100')).toBeInTheDocument();
      expect(screen.getByText('npm install jquery@3.5.0 && npm audit')).toBeInTheDocument();
    });

    // Click Renovate & AI Fix Kit -> verify renovate.json, Claude Code Prompt & GitHub Copilot Prompt
    fireEvent.click(screen.getByText('Renovate & AI Fix Kit'));
    await waitFor(() => {
      expect(screen.getByText(/docs\.renovatebot\.com\/renovate-schema\.json/)).toBeInTheDocument();
      expect(screen.getByText(/1 OpenVEX-suppressed CVE\(s\) automatically excluded/)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Claude Code Prompt'));
    await waitFor(() => {
      expect(screen.getByText(/<context>Remediate partner-portal-spa<\/context>/)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('GitHub Copilot Prompt'));
    await waitFor(() => {
      expect(screen.getByText(/@workspace Create PR upgrading jquery/)).toBeInTheDocument();
    });
  });

  it('navigates Libraries (SBOM), Hosts & OS, and triggers CVE sync cleanly', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // Libraries tab shows frontend jquery component
    fireEvent.click(screen.getAllByText('Libraries (SBOM)')[0]);
    await waitFor(() => {
      expect(screen.getByText('jquery')).toBeInTheDocument();
      expect(screen.getByText('/var/www/partner-portal/dist')).toBeInTheDocument();
    });

    // Hosts & OS tab
    fireEvent.click(screen.getAllByText('Hosts & OS')[0]);
    await waitFor(() => {
      expect(screen.getByText('order-fulfilment-pod')).toBeInTheDocument();
      expect(screen.getByText('azure-functions-00001111')).toBeInTheDocument();
    });

    // Sync CVEs button
    fireEvent.click(screen.getByText('Sync CVEs'));
    await waitFor(() => {
      expect(screen.getByText(/Synced OSV\.dev CVEs \(2 matches\)/)).toBeInTheDocument();
    });
  });

  it('surfaces CISA KEV badges on Overview & Vulnerabilities and filters by KEV', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('1 KEV')).toBeInTheDocument();
    });

    fireEvent.click(screen.getAllByText('Vulnerabilities (CVEs)')[0]);
    await waitFor(() => {
      expect(screen.getByText('CISA KEV · EXPLOITED')).toBeInTheDocument();
      expect(screen.getByText('CVE-2021-44228')).toBeInTheDocument();
      expect(screen.getByText('CVE-2020-11022')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('CISA KEV (1)'));
    await waitFor(() => {
      expect(screen.getByText('CVE-2021-44228')).toBeInTheDocument();
      expect(screen.queryByText('CVE-2020-11022')).not.toBeInTheDocument();
    });

    // Also test Exploitable (Reachable + KEV/High EPSS) filter and EPSS badge
    fireEvent.click(screen.getByText('Exploitable (1)'));
    await waitFor(() => {
      expect(screen.getByText('CVE-2021-44228')).toBeInTheDocument();
      expect(screen.getByText(/EPSS 97\.5%/)).toBeInTheDocument();
      expect(screen.getByText('Internet-Exposed')).toBeInTheDocument();
    });
  });

  it('opens Change Timeline, Compliance & Audit (EU DORA -> PCI-DSS 4.0 + TLS Certs), and Connect Host Wizard', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // Change Timeline tab
    fireEvent.click(screen.getAllByText('Change Timeline')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Runtime drifted on order-fulfilment-pod/)).toBeInTheDocument();
      expect(screen.getByText(/TLS cert partners\.example\.org expires in 9 days/)).toBeInTheDocument();
    });

    // Compliance & Audit tab
    fireEvent.click(screen.getAllByText('Compliance & Audit')[0]);
    await waitFor(() => {
      expect(screen.getByText('EU DORA (ICT Risk & Resilience)')).toBeInTheDocument();
      expect(screen.getByText('DORA-Art9')).toBeInTheDocument();
      expect(screen.getByText('partners.example.org')).toBeInTheDocument();
    });

    // Switch framework to PCI-DSS 4.0
    fireEvent.click(screen.getByText('PCI-DSS 4.0'));
    await waitFor(() => {
      expect(screen.getByText('PCI-DSS v4.0 Technical Readiness')).toBeInTheDocument();
      expect(screen.getByText('PCI-6.3.3')).toBeInTheDocument();
    });

    // Open Connect Host wizard & switch to Windows Server / IIS
    fireEvent.click(screen.getByText('Connect Host'));
    await waitFor(() => {
      expect(screen.getByText('Connect a Host, Cluster, or Cloud Account')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Windows Server / IIS'));
    await waitFor(() => {
      expect(screen.getByText(/karon-agent-windows-amd64\.exe/)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByLabelText('Close onboarding wizard'));
  });

  it('shows Sign in with Google gate when Google SSO is enabled and user is unauthenticated', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/auth/me')) {
          return new Response(
            JSON.stringify({
              sso_enabled: true,
              demo_mode: false,
              authenticated: false,
              login_url: '/auth/google/login',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
      })
    );

    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Sign in with Google')).toBeInTheDocument();
      expect(screen.getByText('Google Workspace SSO Required')).toBeInTheDocument();
    });
  });

  it('navigates from Home Page into Docs, switches guides, and returns Home via header brand', async () => {
    window.history.pushState({}, '', '/');
    render(<App />);
    await waitFor(() => screen.getAllByRole('button', { name: 'Docs' }));

    fireEvent.click(screen.getAllByRole('button', { name: 'Docs' })[0]);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/docs/getting-started');
      expect(screen.getByText('Quick Start, Dry-Run & Local Multi-Runtime Labs')).toBeInTheDocument();
    });

    // Switch to Kubernetes & Helm guide
    fireEvent.click(screen.getAllByText('Kubernetes & Helm')[0]);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/docs/kubernetes');
      expect(screen.getAllByText(/Official Helm Chart/).length).toBeGreaterThan(0);
    });

    // Switch to Windows Server & IIS guide
    fireEvent.click(screen.getAllByText('Windows Server & IIS')[0]);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/docs/windows-iis');
      expect(screen.getAllByText(/applicationHost\.config/).length).toBeGreaterThan(0);
    });

    // Return cleanly to Home Page
    fireEvent.click(screen.getAllByRole('button', { name: /karon\.sh/i })[0]);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/');
      expect(screen.getByText('See what is actually running in production.')).toBeInTheDocument();
    });
  });

  it('exercises Cmd+K Zero-Day Search, Scorecards & DX Export, Runtime Policies, License Risk, and Git Provenance', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // 1. Open Cmd+K Global Zero-Day Search via keyboard shortcut & search "log4j"
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    const searchInput = await screen.findByPlaceholderText(/Zero-Day Search/i);
    fireEvent.change(searchInput, { target: { value: 'log4j' } });

    await waitFor(() => {
      expect(screen.getByText('CVE-2021-44228')).toBeInTheDocument();
      expect(screen.getByText('Copy Zero-Day Incident Brief (.md)')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Preview Brief'));
    await waitFor(() => {
      expect(screen.getByText(/Karon Zero-Day Blast Radius Brief/i)).toBeInTheDocument();
    });
    // Click library hit to jump straight to AppDetailPage and verify Git Provenance + Backstage YAML link
    fireEvent.click(screen.getByText('org.apache.logging.log4j:log4j-core@2.14.1'));
    await waitFor(() => {
      expect(screen.getByText('Code-to-Prod Provenance')).toBeInTheDocument();
      expect(screen.getByText('https://github.com/acme-enterprise/order-fulfilment-api')).toBeInTheDocument();
      expect(screen.getByText(/commit 9a4f81c2e7b0/)).toBeInTheDocument();
      expect(screen.getByText('Backstage YAML')).toBeInTheDocument();
    });

    // 2. Scorecards & Trends tab + DX (getdx.com) catalog JSON preview
    fireEvent.click(screen.getAllByText('Scorecards & Trends')[0]);
    await waitFor(() => {
      expect(screen.getByText('74/100')).toBeInTheDocument();
      expect(screen.getByText('fulfilment-eng')).toBeInTheDocument();
      expect(screen.getByText('30-Day Risk Burn-Down & Hygiene Trend')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Preview DX Payload'));
    await waitFor(() => {
      expect(screen.getByText(/dx\.catalog\.v1/)).toBeInTheDocument();
    });

    // 3. Runtime Policies tab
    fireEvent.click(screen.getAllByText('Runtime Policies')[0]);
    await waitFor(() => {
      expect(screen.getByText('POLICY GATE: FAIL')).toBeInTheDocument();
      expect(screen.getByText(/High-risk license AGPL-3\.0-only/)).toBeInTheDocument();
    });

    // 4. License Risk tab
    fireEvent.click(screen.getAllByText('License Risk')[0]);
    await waitFor(() => {
      expect(screen.getByText('com.itextpdf:itextpdf@5.5.13.3')).toBeInTheDocument();
      expect(screen.getByText(/Strong network copyleft \(AGPL\)/)).toBeInTheDocument();
    });
  });

  it('exercises v0.7.0 Live Attack-Path Graph, Runtime Hardening, OpenVEX Triage, Slack/ServiceNow & RBAC Switcher', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // 1. Org Topology -> Live Dependency & Attack-Path Graph
    fireEvent.click(screen.getAllByText('Org Topology Map')[0]);
    await waitFor(() => screen.getByText(/Live Dependency & Attack-Path Graph/));
    fireEvent.click(screen.getByText(/Live Dependency & Attack-Path Graph/));
    await waitFor(() => {
      expect(screen.getByText(/order-fulfilment-api → POSTGRES/)).toBeInTheDocument();
    });

    // 2. Runtime Hardening tab
    fireEvent.click(screen.getAllByText('Runtime Hardening')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Remote debugger enabled on live java workload/)).toBeInTheDocument();
      expect(screen.getByText(/Remove -agentlib:jdwp/)).toBeInTheDocument();
    });

    // 3. OpenVEX Triage Modal on CVE-2021-44228
    fireEvent.click(screen.getAllByText('Vulnerabilities (CVEs)')[0]);
    await waitFor(() => screen.getByText('CVE-2021-44228'));
    expect(screen.getByText('Export OpenVEX')).toBeInTheDocument();
    fireEvent.click(screen.getByText('CVE-2021-44228'));
    const vexBtn = await screen.findByText('Triage / VEX');
    fireEvent.click(vexBtn);
    await waitFor(() => {
      expect(screen.getByText('OpenVEX Triage & Risk Acceptance')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Save VEX Decision'));
    await waitFor(() => {
      expect(screen.queryByText('OpenVEX Triage & Risk Acceptance')).not.toBeInTheDocument();
    });

    // 4. Slack, ServiceNow, CI Image Gate & Boardroom Briefing tab
    fireEvent.click(screen.getAllByText('Slack & ServiceNow')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Karon Weekly Runtime & Cyber Digest/)).toBeInTheDocument();
      expect(screen.getByText(/\[Karon P0 KEV\] CVE-2021-44228/)).toBeInTheDocument();
      expect(screen.getAllByText(/karon-agent --scan-image/).length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText('Open Print / PDF Briefing')).toBeInTheDocument();
    });

    // 5. RBAC Role Preview Switcher -> switches cleanly to Security Auditor (read-only)
    const roleSelect = screen.getByLabelText('RBAC Role Preview');
    fireEvent.change(roleSelect, { target: { value: 'security_auditor' } });
    await waitFor(() => {
      expect((roleSelect as HTMLSelectElement).value).toBe('security_auditor');
    });
  });

  it('exercises v0.9.0 MCP Server, Org Renovate Preset, SIEM Audit Log & 3rd-Party Integration Docs Hub', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // 1. Open Integrations tab and test live MCP tools/list + Org Renovate Preset + SIEM Audit table
    fireEvent.click(screen.getAllByText('Slack & ServiceNow')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Read-Only MCP Server for Claude Code/i)).toBeInTheDocument();
      expect(screen.getByText(/Org-Wide Shared Mend Renovate Preset/i)).toBeInTheDocument();
      expect(screen.getByText(/SHA-256 Chain Verified/i)).toBeInTheDocument();
      expect(screen.getByText('mtls:prod-agent-01')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Test Live tools/list'));
    await waitFor(() => {
      expect(screen.getByText(/karon_search_blast_radius/)).toBeInTheDocument();
    });

    // 2. Navigate to 3rd-Party Integration Guides in Engineering Docs Hub
    window.history.pushState({}, '', '/docs/integrations-dx-backstage-siem');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Integrating DX \(getdx\.com\), Backstage, Prometheus/i)).toBeInTheDocument();
      expect(screen.getAllByText(/Renovate, Claude & Copilot \(MCP\)/i).length).toBeGreaterThan(0);
      expect(screen.getAllByText(/Slack & ServiceNow/i).length).toBeGreaterThan(0);
    });
  });

  it('exercises v1.1.0 Wave 3 hardening: VEX revoke, SIEM tamper badge, non-looping remediation retry, SBOM pagination & ecosystems', async () => {
    let remAttempts = 0;
    let revokedId: string | null = null;
    const baseFetch = globalThis.fetch as ReturnType<typeof vi.fn>;
    const origImpl = baseFetch.getMockImplementation() as (
      input: RequestInfo | URL,
      init?: RequestInit
    ) => Promise<Response>;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method || 'GET').toUpperCase();
        const ok = (data: unknown) =>
          new Response(JSON.stringify(data), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        if (url.includes('/api/v1/vex/') && method === 'DELETE') {
          revokedId = url.split('/').pop() || null;
          return ok({ status: 'deleted' });
        }
        if (url.endsWith('/api/v1/vex') && method === 'GET') {
          return ok(
            revokedId
              ? []
              : [
                  {
                    id: 42,
                    cve_id: 'CVE-2021-44228',
                    app_id: 'order-fulfilment-api::prod',
                    status: 'risk_accepted',
                    justification: 'inline_mitigations_already_exist',
                    impact_statement: 'WAF mitigation active',
                    expires_at: '2027-01-15',
                  },
                ]
          );
        }
        if (url.includes('/api/v1/audit')) {
          return ok({
            file_sink_enabled: true,
            chain_verified: false,
            total_events: 1,
            events: [
              {
                seq: 1,
                timestamp: '2026-12-15T12:00:00Z',
                action: 'vex.upsert',
                actor: 'admin@example.org',
                target: 'CVE-2021-44228',
                status: 'ok',
                prev_hash: '000',
                entry_hash: 'badhash1234567890',
              },
            ],
          });
        }
        if (url.includes('/apps/') && url.includes('/remediation')) {
          remAttempts++;
          if (remAttempts === 1) {
            return new Response(JSON.stringify({ error: 'transient upstream failure' }), { status: 500 });
          }
          return ok({
            app_id: 'order-fulfilment-api::prod',
            app_name: 'order-fulfilment-api',
            environment: 'prod',
            risk_rating: 'HIGH',
            risk_score: 82,
            generated_by: 'deterministic',
            executive_summary: 'Recovered after manual retry.',
            markdown_report: '# Remediation',
            steps: [],
          });
        }
        return origImpl(input, init);
      })
    );

    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // 1. SIEM Tamper Alert badge renders when chain_verified === false
    fireEvent.click(screen.getAllByText('Slack & ServiceNow')[0]);
    await waitFor(() => {
      expect(screen.getByText(/TAMPER ALERT · Chain Broken/i)).toBeInTheDocument();
    });

    // 2. Vulnerabilities tab exposes Revoke button for saved VEX statement and calls DELETE /api/v1/vex/42
    fireEvent.click(screen.getAllByText('Vulnerabilities (CVEs)')[0]);
    await waitFor(() => screen.getByText('CVE-2021-44228'));
    fireEvent.click(screen.getByText('CVE-2021-44228'));
    const revokeBtn = await screen.findByText('Revoke');
    fireEvent.click(revokeBtn);
    await waitFor(() => {
      expect(revokedId).toBe('42');
    });

    // 3. Components tab includes crates.io ecosystem option
    fireEvent.click(screen.getAllByText('Libraries (SBOM)')[0]);
    await waitFor(() => {
      expect(screen.getByText('Ecosystem: crates.io')).toBeInTheDocument();
      expect(screen.getByText('Ecosystem: RubyGems')).toBeInTheDocument();
    });

    // 4. AppDetailPage failed remediation does NOT infinite-loop and recovers cleanly on Retry click
    fireEvent.click(screen.getAllByText('Applications')[0]);
    await waitFor(() => screen.getByText('order-fulfilment-api'));
    fireEvent.click(screen.getByText('order-fulfilment-api'));
    await waitFor(() => screen.getByText('Modernization & Remediation'));
    fireEvent.click(screen.getByText('Modernization & Remediation'));
    const retryBtn = await screen.findByText('Retry');
    expect(remAttempts).toBe(1);
    fireEvent.click(retryBtn);
    await waitFor(() => {
      expect(screen.getByText('Recovered after manual retry.')).toBeInTheDocument();
    });
    expect(remAttempts).toBe(2);
  });

  it('exercises Interactive Topology Graph protocol filters, datastore blast-radius focus, and SVG/PNG exports', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    fireEvent.click(screen.getAllByText('Org Topology Map')[0]);
    const graphBtn = await screen.findByText(/Live Dependency & Attack-Path Graph/i);
    fireEvent.click(graphBtn);

    // Protocol filter pills & SVG/PNG export buttons render cleanly
    await waitFor(() => {
      expect(screen.getByText('postgres (1)')).toBeInTheDocument();
      expect(screen.getByText('Export SVG')).toBeInTheDocument();
      expect(screen.getByText('Export PNG')).toBeInTheDocument();
    });

    // Click protocol filter pill & Attack Paths Only toggle
    fireEvent.click(screen.getByText('postgres (1)'));
    fireEvent.click(screen.getByText('Attack Paths Only'));

    // Click datastore node in SVG to activate Blast-Radius Focus banner
    const dsNode = screen.getByRole('button', { name: /Focus blast radius for POSTGRES/i });
    fireEvent.click(dsNode);
    await waitFor(() => {
      expect(screen.getByText(/Blast-Radius Focus:/i)).toBeInTheDocument();
      expect(screen.getByText(/1 upstream dependent/i)).toBeInTheDocument();
      expect(screen.getByText(/1 CISA KEV on path/i)).toBeInTheDocument();
    });

    // Clear Focus dismisses banner cleanly
    fireEvent.click(screen.getByText('Clear Focus'));
    await waitFor(() => {
      expect(screen.queryByText(/Blast-Radius Focus:/i)).not.toBeInTheDocument();
    });
  });

  it('renders Teams, Jira, PagerDuty, 1-Click Agent mTLS Enrollment & Multi-Enclave Federation in Integrations tab', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    fireEvent.click(screen.getAllByText('Slack & ServiceNow')[0]);
    await waitFor(() => {
      expect(screen.getByText('Microsoft Teams Adaptive Cards')).toBeInTheDocument();
      expect(screen.getByText('Jira Remediation Epics')).toBeInTheDocument();
      expect(screen.getByText('PagerDuty KEV Escalation')).toBeInTheDocument();
      expect(screen.getByText(/1-Click Agent mTLS Enrollment/i)).toBeInTheDocument();
      expect(screen.getByText('pci-cde-eu')).toBeInTheDocument();
    });

    // Mint a 1-click bootstrap enrollment token & verify CLI command appears
    fireEvent.click(screen.getByText('Mint Bootstrap Token'));
    await waitFor(() => {
      expect(screen.getByText(/--enroll-token=krn_enroll_test123/)).toBeInTheDocument();
    });
  });

  it('exercises Top-3 Fixes Blast-Radius Impact Simulator and SBOM Drift Diff sub-tab', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('order-fulfilment-api'));

    // 1. Open Vulnerabilities -> verify Top-3 Fixes Impact Simulator card & Loaded in Memory pill
    fireEvent.click(screen.getAllByText('Vulnerabilities (CVEs)')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Top-3 Fixes Blast-Radius Impact Simulator/i)).toBeInTheDocument();
      expect(screen.getByText(/eliminates 100% of CISA KEVs/i)).toBeInTheDocument();
      expect(screen.getByText(/Loaded in Memory/i)).toBeInTheDocument();
    });

    // 2. Click affected app pill from Impact Simulator -> opens AppDetailPage -> SBOM Drift Diff tab
    fireEvent.click(screen.getAllByText('order-fulfilment-api')[0]);
    await waitFor(() => screen.getByText('SBOM Drift Diff'));
    fireEvent.click(screen.getByText('SBOM Drift Diff'));
    await waitFor(() => {
      expect(screen.getByText(/Version Changes \(1\)/i)).toBeInTheDocument();
      expect(screen.getByText(/\+ micrometer-core@1\.13\.4/)).toBeInTheDocument();
      expect(screen.getByText(/- commons-collections@3\.2\.1/)).toBeInTheDocument();
    });
  });
});
