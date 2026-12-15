# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery, standard CycloneDX 1.5 SBOMs, and air-gapped enterprise deployability.

---

## Shipped (`v1.0.1` GA / `main`)

- **Production GA & InfoSec Hardening (`v1.0.0` – `v1.0.1`)**: Non-root `UID 10001` `alpine:3.22` + pinned `anchore/grype:v0.122.1` & `syft:v1.18.1` containers, PostgreSQL multi-replica HA (`pg_try_advisory_lock`), audited `schema_migrations`, SQLite hot backups (`--backup`), defense-in-depth CSRF & per-IP rate limiting + ingest concurrency cap, `0` npm audit vulnerabilities + continuous `govulncheck` CI, `SECURITY.md`, `CHANGELOG.md`, `docs/EXECUTIVE_BRIEF.md`, native `.deb`/`.rpm` packages + Cosign-signed CycloneDX 1.5 release SBOM, Vite code-splitting (88 KB gzipped), full 15-tab Playwright browser E2E, and verified **2,500-host / 25,000-component** benchmarks.
- **Zero-Config K8s Pod Attribution, Generic OIDC, Agent mTLS Health, OTLP, Native DX Sync & Idempotent ServiceNow**: `/proc/<pid>/cgroup` pod/label/digest auto-attribution (`ClusterRole` in Helm), provider-agnostic OIDC Discovery (`Google Workspace`, `Microsoft Entra ID`, `Okta`, `Keycloak`, `Auth0`), `GET /api/v1/agents` + X.509 mTLS cert expiry radar, OpenTelemetry OTLP/HTTP export (`--otlp-endpoint`), Grafana dashboard (`deploy/grafana/karon-dashboard.json`), native Windows Service SCM (`KaronAgent`), jittered backoff + local disk spool, first-class `POST /api/v1/integrations/dx/sync`, and idempotent ServiceNow `correlation_id` PATCH upserts.

- **Shared Org-Wide Mend Renovate Preset (`GET /api/v1/renovate-preset.json`)**: Single org-wide (or `?team=` scoped) Mend Renovate preset URL that any repository can extend (`"extends": ["https://karon.internal:8080/api/v1/renovate-preset.json"]`) to inherit live fleet P0 CISA KEV pins (`prPriority: 100`), Legal Guardrails (`enabled: false` on AGPL/BSL/SSPL), EOL base-image priorities, and OpenVEX exclusions.
- **Built-In Read-Only MCP Server (`POST /api/v1/mcp` & `karon-server --mcp-stdio`)**: Standard zero-dependency Model Context Protocol JSON-RPC 2.0 server exposing 7 production-grounded read-only tools and 3 JSON resources directly to **Claude Code**, **GitHub Copilot (VS Code)**, and air-gapped local IDEs — strictly RBAC-scoped with zero secrets or IPs.
- **Server-Side Mutual TLS (mTLS) Agent Auth & SHA-256 Hash-Chained SIEM Audit Log**: Native TLS 1.2+/1.3 + X.509 client-certificate verification (`--tls-cert`, `--tls-key`, `--tls-client-ca`, `--mtls-require-agent`) and tamper-evident JSONL SIEM audit logging (`--audit-log` & `GET /api/v1/audit?format=jsonl`) ready for Splunk, Datadog, Sentinel, and Elastic.
- **Native Go Fuzz Testing & Verified Fleet Load Benchmarks (`make fuzz`, `make bench`)**: 5 native Go fuzz targets across SBOM/ELF/secret-redaction parsers (zero panics) + verified throughput benchmarks (~1,004 parallel snapshots/sec on a single zero-CGO SQLite node; 4.7 ms 100-host overview query).
- **Complete 10-Guide Engineering & 3rd-Party Integration Hub**: Added dedicated integration guides (`docs/INTEGRATIONS.md` + GitHub Pages Docs Hub) covering **Mend Renovate, Claude Code & GitHub Copilot (MCP), Slack, Microsoft Teams, ServiceNow CMDB/Incidents, DX (`getdx.com`), Backstage, Prometheus/Grafana, SIEM (Splunk/Datadog), and CI Policy Gates**.
- **Mend Renovate (`renovate.json`) & AI Coding Agent Fix Kits (Claude Code + GitHub Copilot)**: Per-application `GET /api/v1/apps/{id}/renovate` and `GET /api/v1/apps/{id}/ai-prompts` inside **App Deep Dive → Renovate & AI Fix Kit** (`v0.8.0`).
- **Production Security, Scalability & Memory Hardening Sweep**: Full cross-team RBAC enforcement across all app sub-resources and `DELETE /vex/{id}`, `CSP`/`Permissions-Policy`/conditional `HSTS` security headers, anti-DoS snapshot cardinality caps (`413`), SSRF URL scheme validation, npm `node_modules` path-traversal guard, bounded agent crawler caches, 5-minute post-ingest `daily_metrics` throttling for 1,000+ host fleets, and orphan pruning of `service_edges`, `security_findings`, and aged `change_events`.

- **Live Service-to-Service Dependency & Attack-Path Graph (`GET /api/v1/topology`)**: Passively observes established outbound TCP connections in the agent's existing single-pass socket scan to resolve live inter-service and datastore (`Postgres`, `Oracle`, `MSSQL`, `Db2`, `Redis`, `Kafka`, `RabbitMQ`) dependencies, automatically highlighting **Attack Paths** from Internet-Exposed or CISA KEV workloads to Tier-1 systems inside **Org Topology Map**.
- **Passive Runtime Hardening & Misconfiguration Audit (`GET /api/v1/posture`)**: Zero-impact detection of production apps running as `root`/UID 0/`SYSTEM`, exposed remote debuggers (JVM JDWP `:5005`, Node `--inspect :9229`, Python `debugpy`, Delve), unencrypted exposed datastores, privileged Linux container capabilities (`CapEff`), plaintext CLI secret leaks (`secret-in-cmdline`, counted on-host before redaction without ever storing secrets), and plain HTTP `:80` listeners — wired directly into Runtime Policies (`no-critical-posture`) and **Runtime Hardening**.
- **OpenVEX v0.2.0 Triage & Time-Boxed Risk Acceptance (`GET/POST/DELETE /api/v1/vex`)**: Mark false positives (`not_affected`) or accepted risks (`risk_accepted` with **mandatory expiry date** that auto-reopens on expiry), automatically honored by Runtime Policy Gates and exported as standard **OpenVEX v0.2.0 JSON** (`GET /api/v1/vex?format=openvex`).
- **One-Click Executive CTO / CISO Boardroom Briefing (`GET /api/v1/briefing?format=html`)**: Clean, print-to-PDF standalone HTML executive report combining Org Hygiene Grade, Attack Paths, DORA & PCI-DSS 4.0 scores, High-Risk Licenses, Prioritized P0/P1/P2 Actions, and the Engineering Team League Table.
- **Slack Weekly Executive Digest, ServiceNow CMDB/Incident Integration & Pre-Deploy CI Image Gate**:
  - **Slack Block Kit Digests** (`GET/POST /api/v1/integrations/slack/digest` + optional `--digest-interval=168h` scheduler via `KARON_WEBHOOK_URL`).
  - **ServiceNow CMDB & Security Incidents** (`GET /api/v1/integrations/servicenow/preview` modeling `cmdb_ci_appl` + P0 `incident` tickets offline, plus optional live Table API push via `KARON_SERVICENOW_INSTANCE`/`USER`/`PASSWORD`).
  - **Pre-Deploy CI Container Image Gate** (`karon-agent --scan-image=<ref> --policy-fail-on=high` → `POST /api/v1/policies/evaluate-snapshot`, exiting code `2` on policy violations without polluting prod inventory).
- **RBAC & Team-Scoped Access Control (`KARON_RBAC_FILE` + Demo Role Switcher)**: Maps Google Workspace SSO emails/domains to `admin`, `security_auditor` (read-only), or `team_member` (team-scoped apps, CVEs, posture & VEX) — plus a safe interactive **RBAC Role Preview** switcher in Demo Mode.
- **Instant Global Zero-Day Search (`⌘K` / `Ctrl+K`), Code-to-Prod Git Provenance, Runtime Policy-as-Code (`karon-policy`), Open-Source License Risk Governance & Team Scorecards / DX (`getdx.com`) / Backstage Export**: Shipped in `v0.6.0` and deeply integrated across all `v0.7.0` workflows.
- **Full Top 10+ Languages, Legacy & Mainframe Discovery, Dual SQLite/PostgreSQL, Google Workspace OIDC SSO, Drift Timeline, Passive TLS Cert Monitoring, DORA/PCI-DSS 4.0/ISO 27001/NIS2 Audit Packs, AI Remediation Assistant, Helm Chart, GitHub Pages Docs Hub & Sigstore Cosign**.

---

## Prioritized Backlog (Future / Enterprise Deployment-Dependent)

1. **Bidirectional ServiceNow CMDB Pull & Auto-Close Verification**
   - Pull authoritative owner/team/tier metadata back from ServiceNow CMDB into Karon and auto-resolve opened ServiceNow Security Incidents the moment `karon-agent` confirms a patched library or rotated TLS cert in production.
2. **Live Container Image Digest & SLSA / Cosign Attestation Verification**
   - Verify Sigstore Cosign signatures and SLSA build provenance attestations on running Kubernetes container image digests directly from the DaemonSet.
3. **Multi-Cluster Federated Aggregator**
   - Optional hub-and-spoke federation allowing air-gapped regional Karon servers (e.g. PCI CDE enclave, mainframe DMZ, cloud regions) to roll up executive scorecards into a single global view.
4. **Scheduled DX (`getdx.com`) Automatic Sync Timer**
   - Optional `--dx-sync-interval` background scheduler (building on the already-shipped live `POST /api/v1/integrations/dx/sync` API & UI trigger).
