# Karon Third-Party Integrations & Automation Cookbook

Karon is designed to sit cleanly inside your existing engineering, security, ITSM, and observability stack with **zero vendor lock-in** and **standard open formats** (CycloneDX 1.5, OpenVEX v0.2.0, Prometheus/OpenMetrics, MCP JSON-RPC 2.0, JSONL SIEM, and Backstage YAML).

> Prefer an interactive searchable version? Open the live [Engineering Docs & Integration Guides](https://karon.sh/?docs=integrations-renovate-ai-mcp) on GitHub Pages.

---

## Quick Integration Matrix

| Platform | Integration Method | Auth / Env Vars | Read / Write |
|---|---|---|---|
| **Mend Renovate** | Org preset `GET /api/v1/renovate-preset.json` or per-app `GET /api/v1/apps/{id}/renovate` | Optional `KARON_READ_API_KEY` | Read-only JSON |
| **Claude Code & GitHub Copilot** | Built-in MCP Server (`POST /api/v1/mcp` or `karon-server --mcp-stdio`) + `GET /api/v1/apps/{id}/ai-prompts` | `KARON_READ_API_KEY` / Google SSO RBAC | Strictly Read-Only |
| **Slack & Microsoft Teams** | Real-time KEV/Shadow/TLS/mTLS alerts (`--alert-cooldown`) + Slack Block Kit & **Teams Adaptive Cards 1.4** (`POST /api/v1/integrations/teams/digest`) | `KARON_WEBHOOK_URL`, `KARON_TEAMS_WEBHOOK_URL`, `KARON_DIGEST_INTERVAL=168h` | Outbound Webhook |
| **ServiceNow (Bidirectional CMDB & ITSM)** | Pulls authoritative CMDB metadata (`team`/`owner`/`business_unit`/`criticality`), idempotent `cmdb_ci_appl` + `incident` upsert, and auto-resolves cleared CVEs (`--servicenow-sync-interval`) | `KARON_SERVICENOW_INSTANCE`, `_USER`, `_PASSWORD` | Bidirectional Table API |
| **Jira Remediation Epics** | Idempotent Jira epics (`POST /api/v1/integrations/jira/sync`) embedding live Renovate + Claude Code + Copilot fix prompts | `KARON_JIRA_URL`, `_EMAIL`, `_TOKEN`, `_PROJECT` | Jira REST API |
| **PagerDuty (Events API v2)** | Deterministic `karon-kev::<app>::<cve>` P1 KEV escalations with per-team routing (`POST /api/v1/integrations/pagerduty/trigger`) | `KARON_PAGERDUTY_ROUTING_KEY` | Events API v2 |
| **SCIM 2.0 (Entra / Okta / Google)** | Dynamic group-to-RBAC sync (`karon-admin`, `karon-team-<slug>`) & instant `active=false` deprovisioning (`/scim/v2/Users`, `/Groups`) | `KARON_SCIM_TOKEN` | RFC 7643/7644 SCIM 2.0 |
| **Multi-Enclave Federation & 1-Click mTLS** | Signed gzipped spoke-to-hub rollups (`POST /api/v1/federation/rollup`) & bootstrap mTLS enrollment + zero-restart rotation (`POST /api/v1/enrollment/*`) | `KARON_HUB_URL`, `KARON_HUB_SIGNING_SECRET`, `KARON_ENROLL_CA_CERT` | HMAC-SHA256 / PKI mTLS |
| **DX (`getdx.com`)** | `GET /api/v1/scorecards` (`dx_catalog_preview`) + scheduled HA-locked `POST /api/v1/integrations/dx/sync` (`--dx-sync-interval`) | `KARON_READ_API_KEY`, `KARON_DX_API_TOKEN` | Catalog & Scorecards Sync |
| **Spotify Backstage** | `GET /api/v1/apps/{id}/backstage` (`catalog-info.yaml`) | Optional `KARON_READ_API_KEY` | Standard YAML Entity |
| **Prometheus & Grafana** | `GET /metrics` (20+ runtime, EOL, KEV, attack-path, license & TLS gauges) | Optional `KARON_READ_API_KEY` | Pull Scrape |
| **Splunk / Datadog / Elastic / Sentinel** | `--audit-log=/var/log/karon/audit.jsonl` OR `GET /api/v1/audit?format=jsonl` | `admin` / `security_auditor` RBAC or `KARON_READ_API_KEY` | SHA-256 Hash-Chained JSONL |
| **GitHub Actions / GitLab CI** | `karon-agent --scan-image=<ref> --policy-fail-on=high` | `KARON_API_KEY` or mTLS client cert | Exit Code `0` / `2` |

---

## 1. Mend Renovate (Org-Wide Preset & Per-App Config)

Static Renovate configs don't know which vulnerabilities are actually deployed in production, which CVEs have OpenVEX waivers, or which dependencies carry unapproved `AGPL` / `BSL` / `SSPL` licenses.

### Option A — Org-Wide Shared Preset (Recommended)
Add one line to `renovate.json` in every service repository:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "https://karon.internal:8080/api/v1/renovate-preset.json"
  ]
}
```

What Karon automatically maintains in `/api/v1/renovate-preset.json`:
- **P0 CISA KEV & Critical CVEs (`prPriority: 100`, `schedule: ["at any time"]`)** with `allowedVersions: ">=<fixed>"` and live production affected-service notes.
- **Legal Guardrails (`enabled: false`)** blocking silent auto-bumps on high-risk copyleft/source-available libraries (e.g., `com.itextpdf:itextpdf`) with permissive replacement notes (`org.apache.pdfbox:pdfbox`).
- **EOL Runtime Modernization (`prPriority: 80`)** prioritizing Dockerfiles and toolchain upgrades.
- **OpenVEX suppression**: CVEs marked `not_affected` or `risk_accepted` are excluded so teams never receive duplicate PR noise.
- **Weekly routine batching (`prPriority: 10`)** for non-security updates.

### Option B — Per-Team or Per-App Export
```bash
# Team-scoped preset:
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/renovate-preset.json?team=supply-chain" -o renovate.json

# App-specific renovate.json:
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/renovate?download=1" -o renovate.json
```

---

## 2. Claude Code & GitHub Copilot (Built-In Read-Only MCP Server)

Karon embeds a **zero-dependency, strictly read-only Model Context Protocol (MCP) JSON-RPC 2.0 server** exposing **7 tools** (`karon_overview`, `karon_search_blast_radius`, `karon_get_app_context`, `karon_get_fix_kit`, `karon_get_attack_paths`, `karon_list_policy_violations`, `karon_get_team_scorecards`) and **3 resources** (`karon://overview`, `karon://renovate-preset.json`, `karon://scorecards`).

> **Security Guarantee**: MCP responses strip host IPs, raw process command lines, and credentials, enforce caller RBAC team scopes, and record every tool invocation to Karon's SHA-256 SIEM audit stream.

### Claude Code (HTTP Transport)
```bash
claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \
  --header "Authorization: Bearer ${KARON_READ_API_KEY}"
```

### GitHub Copilot / VS Code (`.vscode/mcp.json`)
```json
{
  "inputs": [
    {
      "id": "karon_read_token",
      "type": "promptString",
      "description": "Karon Read API Bearer Token",
      "password": true
    }
  ],
  "servers": {
    "karon-runtime-atlas": {
      "type": "http",
      "url": "https://karon.internal:8080/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer ${input:karon_read_token}"
      }
    }
  }
}
```

### Air-Gapped / Local Stdio Transport (`karon-server --mcp-stdio`)
```json
{
  "mcpServers": {
    "karon": {
      "command": "/usr/local/bin/karon-server",
      "args": ["--mcp-stdio", "--db=/var/lib/karon/karon.db"]
    }
  }
}
```

### Copy-Ready Prompts (No MCP Required)
Every application in `/app` → **Renovate & AI Fix Kit** also provides 1-click sanitized prompts via `GET /api/v1/apps/{id}/ai-prompts` (`claude_code_prompt` and `copilot_prompt`).

---

## 3. Slack & Microsoft Teams

### Real-Time CRITICAL / CISA KEV Alerts + Weekly Executive Digests
1. Create an **Incoming Webhook** in Slack (e.g. `#security-alerts` or `#platform-hygiene`) or Microsoft Teams.
2. Configure `karon-server`:

```bash
export KARON_WEBHOOK_URL="https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"
export KARON_DIGEST_INTERVAL="168h"   # Optional automated weekly Monday Block Kit digest
./bin/karon-server --addr=:8080 --db="$KARON_DB" --web-dir=web/dist
```

3. Preview or trigger a digest on demand:
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '.summary_text'

curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '{sent, delivery_note}'
```

---

## 4. ServiceNow (CMDB `cmdb_ci_appl` & P0 Security Incidents)

Karon models live application CIs (including exact runtime version, EOL status, and Git provenance) and P0 Security Incidents (actively exploited CISA KEVs, expired TLS certs, and critical posture findings).

### Step 1 — Preview Without Credentials (CAB / ITSM Review)
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/servicenow/preview" | \
  jq '{live_connected, cmdb_count: (.cmdb_records|length), incident_count: (.incidents|length)}'
```

### Step 2 — Least-Privilege ServiceNow Account & Live Sync
1. Create a ServiceNow user (e.g., `svc_karon_sync`) with **Web service access only** enabled.
2. Grant Table API write ACLs strictly to:
   - `/api/now/table/cmdb_ci_appl`
   - `/api/now/table/incident`
3. Set environment variables on `karon-server`:
```bash
export KARON_SERVICENOW_INSTANCE="https://your-org.service-now.com"
export KARON_SERVICENOW_USER="svc_karon_sync"
export KARON_SERVICENOW_PASSWORD="${SNOW_SERVICE_PASSWORD}"
```
4. Trigger **idempotent** live sync (looks up existing `correlation_id` via `GET` and `PATCH`es in place so repeated runs create zero duplicate CIs or incidents):
```bash
curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/servicenow/sync" | jq '{created_count, updated_count, sync_note}'
```

---

## 5. DX (`getdx.com`) Engineering Intelligence & Scorecards

DX combines developer experience telemetry with software catalog properties and engineering scorecards. Karon exposes live, production-grounded entities (`identifier`, `name`, `owner_team`, `domain`, `properties.hygiene_score`, `eol_count`, `kev_count`, `provenance_coverage_pct`) in `GET /api/v1/scorecards` AND ships a native server-side push endpoint (`POST /api/v1/integrations/dx/sync`).

### Native Server-Side Push into DX Entities API
```bash
export KARON_DX_API_TOKEN="${DX_WEB_API_TOKEN}"
export KARON_DX_API_URL="https://api.getdx.com"   # optional default

# Trigger from UI (Integrations -> Sync Catalog to DX) or nightly cron:
curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/dx/sync" | jq '{synced_count, total_entities, sync_note}'
```

### Alternative Pull Script (Offline / Air-Gapped Staging)
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/scorecards" | \
jq -c '.dx_catalog_preview[]' | while read -r entity; do
  curl -fsS -X POST "https://api.getdx.com/entities.upsert" \
    -H "Authorization: Bearer ${DX_WEB_API_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$entity"
done
```

> You can also pull the complete executive inventory CSV (`GET /api/v1/export/inventory.csv`) or 30-day team burn-down array (`.trends` in `/api/v1/scorecards`) into DX Data Cloud / BigQuery / Snowflake.

---

## 6. Spotify Backstage Software Catalog

Export a valid `backstage.io/v1alpha1` `Component` manifest for any live application (including legacy VMs and mainframes that lack a `catalog-info.yaml` in Git):

```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/apps/order-fulfilment-api::prod/backstage" -o catalog-info.yaml
```

---

## 7. Prometheus & Grafana

Scrape `GET /metrics` with your `KARON_READ_API_KEY` Bearer token:

```yaml
scrape_configs:
  - job_name: karon
    scrape_interval: 60s
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/secrets/karon_read_api_key
    static_configs:
      - targets: ['karon-server.karon-system.svc:8080']
```

Key exported gauges:
- `karon_org_hygiene_score` (0–100)
- `karon_kev_vulnerabilities_total` & `karon_exploitable_cves_total`
- `karon_attack_paths_total`
- `karon_eol_processes_total` & `karon_eol_hosts_total`
- `karon_tls_certs_expired_total` & `karon_tls_certs_expiring_total`
- `karon_high_risk_licenses_total`, `karon_posture_findings_total`, `karon_policy_violations_total`
- `karon_agents_online_total`, `karon_agents_stale_total`, `karon_agents_mtls_expiring_total`, `karon_agents_version_drift_total`

> **Ready-to-import Grafana Dashboard**: Import [`deploy/grafana/karon-dashboard.json`](../deploy/grafana/karon-dashboard.json) directly into Grafana (Dashboards → Import) for instant executive & SRE panels.

---

## 8. SIEM Audit Stream (Splunk, Datadog, Microsoft Sentinel, Elastic)

Every security-relevant event (`snapshot.ingested` with verified `mTLS CN`, `vex.upserted`, `vex.deleted`, `mcp.tool_called`, `policy.ci_gate_evaluated`, `slack.digest_sent`, `servicenow.synced`, `auth.denied`) is written to an append-only **SHA-256 hash-chained JSONL** audit log (`prev_hash` → `entry_hash`).

### Option A — Local File Sink (Fluent Bit / Splunk Universal Forwarder / Datadog Agent)
```bash
./bin/karon-server --addr=:8443 --db="$KARON_DB" \
  --audit-log=/var/log/karon/audit.jsonl \
  --tls-cert=/etc/karon/tls/server.crt --tls-key=/etc/karon/tls/server.key \
  --tls-client-ca=/etc/karon/tls/agent-ca.pem --mtls-require-agent
```

### Option B — Authenticated NDJSON Pull API
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8443/api/v1/audit?format=jsonl&limit=500"
```

---

## 9. GitHub Actions / GitLab CI Pre-Deploy Image Gate

Block merges or deployments introducing CISA KEVs, high-risk copyleft licenses (`AGPL`/`BSL`), EOL runtimes, or critical hardening violations **without mutating live production inventory**:

```yaml
- name: Karon Pre-Deploy Policy Gate
  env:
    KARON_API_KEY: ${{ secrets.KARON_API_KEY }}
  run: |
    karon-agent --scan-image="ghcr.io/your-org/order-api:${GITHUB_SHA}" \
      --server="${{ vars.KARON_SERVER_URL }}" \
      --app="order-api" --env="prod" --policy-fail-on=high
```
Exits `0` on `PASS` and `2` on `FAIL` with a JSON violation report to stdout.

---

## 10. OpenTelemetry (OTLP/HTTP Metrics — Datadog, Dynatrace, New Relic, Grafana Cloud)

Stream live Karon KPIs (`karon.apps.total`, `karon.vulnerabilities.critical`, `karon.vulnerabilities.kev`, `karon.eol.processes`, `karon.attack_paths.total`, `karon.agents.online`, `karon.agents.mtls_expiring`) directly to any OTLP/HTTP Collector without installing extra SDKs:

```bash
./bin/karon-server --addr=:8443 --db="$KARON_DB" \
  --otlp-endpoint="https://otlp-gateway-prod-eu-west-0.grafana.net/otlp/v1/metrics" \
  --otlp-headers="Authorization=Basic ${GRAFANA_OTLP_TOKEN}" \
  --otlp-interval=60s
```

---

## 11. Enterprise OIDC SSO (Google Workspace, Microsoft Entra ID, Okta, Keycloak)

Karon supports standard OpenID Connect Discovery (`/.well-known/openid-configuration`) for zero-friction corporate SSO:

```bash
# Microsoft Entra ID (Azure AD)
export KARON_OIDC_ISSUER="https://login.microsoftonline.com/<TENANT_ID>/v2.0"
export KARON_OIDC_CLIENT_ID="<APP_CLIENT_ID>"
export KARON_OIDC_CLIENT_SECRET="<APP_CLIENT_SECRET>"
export KARON_OIDC_ALLOWED_DOMAINS="your-org.com"
export KARON_SESSION_SECRET="$(openssl rand -hex 32)"

# Okta (same variables — just swap the issuer URL)
export KARON_OIDC_ISSUER="https://your-org.okta.com/oauth2/default"
```

Register callback URL `https://<your-karon-host>/auth/oidc/callback` (or `/auth/google/callback` for Google Workspace). Combine with `--rbac-file` for per-team RBAC isolation.
